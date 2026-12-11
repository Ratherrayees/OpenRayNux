<!-- Modified by OpenRayNux contributors. -->
# 12 — Verification Register & Freshness Policy

Status: **Draft v0.5** · Adopted 2026-09-30 · last full reconciliation **2026-10-10**
against `HEAD` (`1fa2d0b`); previously reconciled 2026-10-08 against `c5934970`. The counts
below were re-measured **2026-10-24** against the current worktree; that re-measurement is
not a full re-read of every row.

**Canonical per-ID audit ledger:** the 136-ID ledger from the 2026-10-21 independent audit is
maintained as a local-only record and is not part of this repository; its two parts record the
audit-baseline status and the current working-tree dispositions separately.

**Re-measured 2026-11-11 against this working tree:** **109 V-rows** (V-01 … V-110; V-44
deliberately unused) plus the non-V rows `K.1` and `F-26` = **111 bolded table rows**.
The count above was carried forward unverified from 2026-10-24 until the 2026-11-08
batch; the rows it gained are V-103, V-104, V-105 and V-106 below, all four checked
against the code in this tree — V-103 to V-105 on 2026-11-06, V-106 on 2026-11-08. The
2026-11-10 batch adds **V-107** and **V-108**, both open, neither closing an open
finding: V-107 records the pinned container's vulnerable bubblewrap package, V-108 the
conditional application-side reachability and the helper/workspace validation gap. They
are separate rows on purpose — remediating one does not remediate the other, and either
read alone would misstate the position.
The 2026-11-11 batch adds **V-109** and **V-110**. V-109 is **OPEN**: what a sandbox
refusal leaves behind — a task `running` under a live lease, its approval spent, blocked
from retry and re-execution while the daemon runs, recovering at the next daemon start or
ending on `task/cancel`. It is an availability and recoverability gap, **not** an execution
or disclosure defect: the refusal is correct, the effect is recorded `not-performed`, and no
side effect is duplicated. V-110 is **FIXED**: the G9 refusal diagnostic could not fire,
because a `printf … | grep -q` pipeline reports the producer's SIGPIPE death (141) rather
than grep's 0 under `set -o pipefail` — so the `if` was false on a match. The shared helper
and its self-tests now make it fire, and a structural check proves the gate is wired to it.
No V-ID appears twice. The previous "96 V-rows" and "now 102" figures were stale: `V-98`,
`V-99`, `V-100`, `V-101` and `V-102` had been added without a full recount. V-96 was
reclassified from `*(undefined)*` to a recovered definition on 2026-10-10; see the note
below. Every V-ID cited anywhere in `docs/` is present here, with the single exception of
**V-44**, which is cited in `09-decisions.md` and `README.md` *as* the deliberately-unused
identifier.

## 2026-11-18 reconciliation against `main` at `358b547` (PR #14)

This section records a read-then-write reconciliation of the rows named below against the
merged source and measured local/CI evidence. It supersedes the stale portions of those
rows; the row bodies are retained as history, per the freshness policy above. The protected
audit ledger remains local-only and is not present in this repository.

**Baseline.** `main = 358b547` (tree `ab1b8c9e`), merge of PR #14. The local checkout was
fast-forwarded from `4164fa3` on 2026-11-18 after verifying ancestry and a clean tree. PR
#14 changed `orxnud-store`'s `fsync_file` unconditionally (portable write-open), added two
`#[cfg(windows)]` recovery tests and one Windows CI step; other Linux-relevant source is
unchanged from `e0f6784`. Hosted evidence: run **44298832443**, schedule event, six jobs
green, recorded G9 1898 passed / 116 skipped. Local host: Fedora 44, kernel
`7.3.4-200.fc44.x86_64`, rustc/cargo 1.98.1, bwrap **0.12.0**, cgroup v2 controllers
delegated, unprivileged user namespaces available.

**V-107 — dependency remediated, with a reproducibility boundary.** The stale row says the
lane installs Bookworm bubblewrap 0.8.0 via `apt-get`. `scripts/run-sandbox-tests.sh` now
builds **0.13.1** from a pinned upstream archive (`bubblewrap_0.13.1.orig.tar.xz`, SHA-256
`0e85c8702248b8dd64144f594147553650cdd0e4c951690345faace79c217c4d`), verifies the digest
before extraction, builds without setuid, asserts a Meson `assume_kernel` of empty, checks
file/mode/version/PATH, refuses a package-owned or foreign binary at the default path, and
asserts the `env -i` lookup the supervisor actually performs. Upstream confirms
CVE-2026-87766 / GHSA-pxhw-h44j-8pfx affects versions **before 0.12.0** and was fixed in
0.12.0 by `openat2`/`RESOLVE_IN_ROOT`; the published 0.13.1 checksum matches the pin.
Hosted run 44298832443 confirms checksum, reported version and unprivileged lookup. This is
a **source pin, not a reproducible build**: build dependencies still resolve from live
Bookworm repositories (S-24). The host's 0.12.0 is a separate, also-fixed version used by
`--host` runs.

**V-67 — split into three distinct statuses.** The row's headline ("no stdin channel",
payload in argv, "not fixed") is stale and contradicted by its own later amendment. The
payload half is fixed and locally executed: `ORXNUD-STDIN/1` framing, a dedicated stdin
writer that closes after the payload, bounded length checks, and
`the_payload_does_not_appear_in_the_bwrap_argument_vector`. On this host the write-text,
read-text, governed-path and isolation suites passed 17/17, 11/11, 41/41 and 26/26.
The **credential half remains open and separate**: `SandboxSpec.env` is rendered into
bwrap `--setenv K V` argv by `build_command`, so a credential-bearing Tier-1 capability
would expose its value in argv; no such capability ships (ADR-0054 Decision 5), so the
R-1 condition cannot be exercised end to end. `filesystem/write-text` stays refused by
default even with a valid approval; no operator switch enables it. Do not close V-67 as a
single item.

**V-108 — configuration gap retained, old exploit neutralised by bwrap ≥ 0.12.0.** The
original finding required a helper beneath the workspace, a symlink supplied by workspace
content, and a usable original-host `/oldroot` source during setup under 0.8.0. The first
condition is still true in source: `prepare_state_paths()` has no helper-outside-workspace
assertion, and read-text still emits `[workspace, helper]` read-only grants in that order.
Bubblewrap 0.12.0+ confines setup-time path resolution to the sandbox root, so the specific
`/oldroot` symlink escape does not apply to either the local 0.12.0 host or the 0.13.1 CI
lane. A minimal disposable reproduction against 0.12.0 produced no host escape (bwrap
refused during setup); that is negative evidence with a fixture caveat, not an exploit
proof. The explicit separation invariant is still warranted independently of the CVE.

**V-109 — unchanged core facts; TUI recovery path improved.** The refusal chain, spent
approval, `not-performed` warrant, restart recovery and `task/cancel` exit are unchanged.
The TUI now exposes `task/cancel` and renders the daemon's actual cancellation response.
On the original `cli_e2e` startup failures: three controlled runs under CPU saturation
reproduced `a_sandbox_refusal_recovers_on_the_next_daemon_start` failing at
`cli_e2e.rs:533` ("connect to the daemon"). The harness's `await_socket` waits for the
socket *file* and then sleeps a fixed 300 ms rather than confirming a successful RPC, and
`spawn_daemon_without_bwrap` returns an unguarded `Child`, so a panic at that point leaks
the daemon. This explains the leaked test daemon and one reproduced case; the other ten
originally failing tests were not reproduced and remain the same class of startup-timing
issue, not a diagnosed product defect.

**TUI evidence added in this reconciliation window (uncommitted work).** Phase 1 and 1.1
added a shared, terminal-agnostic approval workflow in `orxnuctl::approval`, a one-step TUI
task workflow using daemon-issued claim generations, immediate rendering of the daemon's
`uncertainty` fields, disclosure details in the review pane, and six Ratatui rendering
tests. Local verification: fmt clean, strict Clippy clean, 127 CLI+TUI tests, 73 daemon
regression tests, full gates with G9 2072/2072 (2 leaky, 6 skipped), G12 skipped.

**Phase 1.3 evidence, added 2026-11-18 (same uncommitted working tree).** Terminal-safety
and state-consistency corrections were applied to the five authorized paths — bounded
Unicode-safe display sanitization (F-04), a typed allowlisted approval payload (F-05), a
shared open-review guard (F-06), sanitization of all untrusted TUI fields (F-07), and
selective test-gap closure (F-09). The README evidence wording was also clarified. Fresh
verification on that working tree: `cargo fmt --check` and strict Clippy clean; **144**
CLI+TUI tests passed (up from 127); **73** daemon regression tests passed; full gates
passed with G9 **2089 run, 2089 passed (2 leaky), 6 skipped** and G12 skipped for want of a
release tag. These are working-tree figures on 2026-11-18, not results from clean `main`
and not hosted CI figures. The leaky count is process accounting and has varied between 1
and 2 across runs; the historical 2072/2072 figure above is retained as the Phase 1/1.1
record. F-08 (pre-existing sequential terminal cleanup) remains separate and unresolved.

**Phase 1.4 evidence, added 2026-11-18 (same uncommitted working tree).** Correctness and
approval-outcome corrections were applied: numeric daemon fields now render from strict
`Value::Number` values and the status key is `protocol` (SEC-01); failed approval
submissions are classified as definite daemon refusal, definite non-submission, or
conservative `Transport`/`Malformed` "outcome unknown", with the review consumed and no
automatic retry (SEC-02); the vacuous CLI canary test was replaced with hostiles injected
into the renderer's input (SEC-03); review confirmation is refused when the production
layout cannot display every review field, while decline stays available (RISK-01); and
proposal-ID input entry is guarded while a review is open (RISK-03). Fresh verification:
`cargo fmt --check` and strict Clippy clean; **157** CLI+TUI tests (up from 144) and **73**
daemon regression tests passed; full gates passed with G9 **2102 run, 2102 passed (2 leaky),
6 skipped** and G12 skipped for want of a release tag. Focused tests for status rendering,
each approval-outcome class, review geometry, the proposal-input guard and the CLI canary
each passed individually. These are working-tree figures, not clean-`main` or hosted CI
results; earlier 2072/2089 figures are retained as historical records. Remaining limits:
ZWJ/ZWNJ are escaped and may alter legitimate shaping; truncated grapheme clusters can be
split; `TestBackend` does not prove terminal-emulator byte behavior; `Transport` errors do
not distinguish write from read failure, so the conservative unknown classification is
used; and F-08 remains unresolved.

**Phase 1.5 evidence, added 2026-11-18 (same uncommitted working tree).** The geometry gate
was rebuilt on Ratatui's own `WordWrapper`: a private `review_paragraph` supplies both the
rendered paragraph and an offscreen-buffer row-count probe, replacing the underestimating
`div_ceil` heuristic (K1). `review_displayable` is now a private flag with a false default,
changed only by an event-loop-driven setter, so a direct app-method confirmation before
measurement is refused. CLI `render_recipient` now routes the daemon label through the
shared `safe_recipient` policy, and its canary tests inject hostile values into the exact
`recipient` field production reads (K2/K3). Fresh verification: `cargo fmt --check` and
strict Clippy clean; **163** CLI+TUI tests and **73** daemon regression tests passed;
full gates passed with G9 **2108 run, 2108 passed (1 leaky), 6 skipped** and G12 skipped.
Focused tests covered the reported 169-cell path at inner widths 98–102 (measurement
equals actual renderer rows plus borders), exact minimum and one-row-below geometry,
double-width and escaped tokens, direct unmeasured confirmation, clipped confirmation,
decline while clipped, and hostile CLI recipients. A controlled PTY run with the actual
TUI binary and a test-only isolated daemon at 100x40 showed the 169-cell review with `y`
refused and no approval issued; after resize to 180x40 the same `y` produced `approval
issued`. This is a PTY result with a test-only daemon, not proof of every terminal
emulator's byte-level behavior, and the production provider configuration was not
exercised. Earlier 2072/2089/2102 figures are retained as historical working-tree records;
F-08 remains unresolved.

**Phase 1.6 evidence, added 2026-11-18 (same uncommitted working tree).** J1 was corrected:
the daemon serializes ceilings and disclosure prose under `preview.disclosure`
(`runtime.rs:4945-4966`), so both CLI `render_read_preview` and the TUI review pane now read
all ceilings and limits/timing from that nested object; fixtures with top-level duplicates
were removed, and tests assert decoys are ignored and missing nested fields stay missing.
Long nested prose is escaped sentence-by-sentence with the shared sanitizer so no security
fact is lost to the display bound. J2 was resolved structurally: the arbitrary public
`set_review_displayable(bool)` was replaced by `ReviewGeometry::from_measurement(...)` and
`App::set_review_geometry`, so confirmation eligibility is derived from measured pane
dimensions and cannot be asserted directly; the renderer-derived calculation remains the
single source. J3's canaries were moved into the `recipient` field that `render_recipient`
actually reads. Fresh verification: `cargo fmt --check` and strict Clippy clean; **170**
CLI+TUI tests and **73** daemon regression tests passed; full gates passed with G9 **2115
run, 2115 passed (2 leaky), 6 skipped** and G12 skipped. Focused runs for nested ceilings,
top-level decoys, missing nested fields, hostile nested strings, review decoys, the J2 API
and the CLI canary each passed. Earlier 2072/2089/2102/2108 figures remain historical
working-tree records; F-08 remains unresolved. Remaining limits: measured PTY evidence is
not universal emulator proof, Unicode classification is a targeted policy, and the daemon
projection is trusted for the recipient label's structure.

**Phase 1.7 evidence, added 2026-11-18 (same uncommitted working tree).** J1 was completed:
the CLI and TUI now share `orxnuctl::task::safe_disclosure_prose`, which splits the daemon's
real multi-sentence `preview.disclosure.limits`/`timing` text at sentence/clause boundaries
and applies the bounded sanitizer to each segment, so every security-relevant fact is shown
by both interfaces. Tests use the exact production prose and assert the 32768-byte/8-entry
limit, the "skipped entirely, not truncated" statement, limits and timing; hostile long
prose is escaped, decoys ignored, missing nested fields stay missing, and an oversized
disclosure fails closed because the renderer-derived geometry cannot fit. The J2
clarification below records the public API accurately. Fresh verification: `cargo fmt
--check` and strict Clippy clean; **175** CLI+TUI tests and **73** daemon regression tests
passed; full gates passed with G9 **2120 run, 2120 passed (2 leaky), 6 skipped** and G12
skipped. Focused runs for production prose, CLI/TUI parity, hostile long prose, fail-closed
oversized disclosure, nested decoys and the 169-cell geometry regression each passed. A
controlled PTY run with the actual TUI binary and an isolated `Runtime::start_with` daemon
(the only persisted transcript: `/tmp/opencode/p17-pty-transcript.txt`) showed the 169-cell
review, the 32768/8-entry disclosure text, `y` refused with an outcome-not-submitted notice,
and no approval issued. PTY output is not proof of every terminal emulator's byte-level
behavior; no production provider configuration was exercised. Earlier 2072/2089/2102/2108/
2115 figures remain historical working-tree records; F-08 remains unresolved.

**Clarification added 2026-11-18 (Phase 1.7) to the J2 disposition above.** The phrase
"J2 was resolved structurally" described the removal of the arbitrary public boolean
setter, not an unforgeable security capability. `ReviewGeometry`, its
`from_measurement` constructor and `App::set_review_geometry` remain public
(`app.rs:140-155`, `:512-513`), and an external caller can supply dimensions of its
choosing. The production TUI event loop derives those dimensions from the shared
Ratatui renderer measurement on every iteration, the confirmation gate defaults closed,
and `decide_review` checks the stored result. The public API therefore represents a
UI/application invariant, not a security capability: constructing a favourable
measurement does not grant approval authority, bypass daemon challenge validation or
submit an approval without a human pressing `y`. Historical wording is retained per the
freshness policy; this paragraph is the current, precise disposition.

**Correction added 2026-11-18 after the final verification audit.** The earlier sentence in
this section said that the live model-initiated file-read TUI flow was **not** verified. That
accurately described the evidence available when the section was first written: the shipped
daemon refuses a local plaintext provider (`provider-plaintext-refused`), and no production
plaintext override exists. The flow has since been exercised against an isolated test-only
daemon constructed through the public `Runtime::start_with` seam with a custom read-proposing
provider, using the shipped TUI binary driven through a PTY and a temporary state root, with no
real credentials, no keyring access, no external provider contact and no production TLS policy
change. The review pane displayed the operation, path, sanitized recipient and disclosure
constraints; neither the challenge nor the file sentinel appeared before approval; `y`
confirmation was required; execution returned an uncertain verdict; and the TUI immediately
displayed `NeedsVerification — human-adjudication` with the statement that the daemon had not
established the effect. The run ended without an error or leftover test process. This verifies
the disclosure-review flow against that isolated test-only daemon only: it does **not**
establish that a production plaintext HTTP provider is allowed, that the production provider
configuration was exercised, or that every provider or TLS configuration works. The shipped
daemon's plaintext-provider refusal remains intact.

**Three numbering gaps, all deliberate**, recorded rather than renumbered because
renumbering would break every existing citation, and because a silent gap is
indistinguishable from an omission — which is precisely the failure this register exists to
catch: **V-44** is unused, and **ADR-0041** and **ADR-0042** are unused. A future entry that
needs V-44 or ADR-0041 should take it rather than skip past it. A fourth, **V-96**, was
until 2026-10-10 recorded in this file as a fourth, *undeliberate* gap; that record was
wrong and is corrected below.

**The fourth gap, V-96, is now closed, and it was closed here by recovery rather than by
invention.** V-93, V-94, V-95 and V-97 were carried out and are recorded below as of this
reconciliation. This register, until 2026-10-10, also recorded V-96 as `(undefined)` and
asserted that *no definition of V-96 exists anywhere in this repository — not in `docs/`,
not in the commit history, not in the tree*. **That assertion was false**, and it was false
in a way this register exists to prevent, because the evidence was in this repository the
whole time.

V-96 was defined, implemented and cited:

* **Defined** — `08-testing-engineering-standards.md` §"Platform boundary", row
  `cfg(target_os)` gate: *"**V-96:** it matched raw text, so a comment could switch it off
  and seven of nine `cfg` spellings -- every nested one -- were invisible; G3 now classifies
  source lexically and reads predicates at any depth. Self-tested against fixtures by gate
  G13."*
* **Implemented** — commit `7bf9da8` *"test(ci): drive the boundary gates against adversarial
  rewrites"*, which added the fixture-driven self-tests and the lexical classifier
  (`scripts/rustscan.py:58-176` `code_mask`, a real Rust lexer for nested block comments,
  raw strings, escapes and the char-literal/lifetime ambiguity;
  `scripts/gate_policy.py` predicate reading at any depth;
  `scripts/gate-selftest.py:126-135`, which drives the **real** `scripts/ci-gates.sh` over
  temporary fixture trees and reads the process exit code as the verdict).
* **Cited** — the same `08` row, and commit `b73246d` *"refactor(gates): anchor G2d on the
  authority surface policy now owns"*.

**How the false claim survived.** It was written during a reconciliation that correctly
found V-93/V-94/V-95/V-97 *missing* from this file, and the search that established "V-96 is
undefined" looked for a row here rather than for the identifier across `docs/`. An
identifier that is defined in one document and numbered in another is exactly the
cross-document drift this file is supposed to make visible; asserting its absence, in the
document whose job is to be complete, turned a reconciliation into a fabrication. The row
has been rewritten below from recovered evidence. **Nothing was renamed and no identifier
was invented.**

**What this does not claim.** The recovered row records the fix that exists, and it names
the residual gap found on 2026-10-10 rather than closing over it: gate G3 still matches
platform API paths *literally*, so importing the path once under an alias defeats it.

> **What was stale before this reconciliation, recorded because the drift is the lesson.**
> The header claimed 86 entries / V-01…V-87 while the file already contained V-88 through
> V-92, and V-93/V-94/V-95/V-97 had landed in `main` with **no** entry at all. Four
> verification slices of real work were undocumented, and the artifacts proving them
> (`v94_reproduction.rs`, `v95_atomicity.rs`, `v95_concurrency.rs`,
> `v97_effect_visibility.rs`, `v97_proposal_identity.rs`) sat in the tree with nothing
> pointing at them. A register that under-reports is worse than no register, because it
> asserts a completeness it does not have.

**What "verified" means here.** A `last verified` date is a claim that the verification
source was *read on that date*, not that nothing has changed since. Where an entry's
trigger has fired and the entry has been re-read, the row says so in its prose. Where a
trigger has fired and the entry has *not* been re-read, that is the register's own failure
mode and several rows below now name it.

---

## 1. The rule

> **Every architectural claim in this repository that can become false over time
> MUST have:**
>
> 1. a **verification source** — the authoritative place that would tell us it
>    changed, and
> 2. a **review trigger** — the specific, checkable event that makes us re-read
>    it, and
> 3. a **last-verified date**, and
> 4. a **named consequence** if it silently drifts.

A claim without these is an assumption wearing a decision's clothes. This
register makes the difference visible and gives each claim an owner.

**Why this exists.** Every major architecture decision in `09-decisions.md` rests
on an external fact that will change: a spec revision, a release, a licence, a
platform requirement. The TypeScript 7 incident in ADR-0005's amendment record is
the worked example: a claim that was *true but insufficiently checked* became a
wrong architectural decision, and it was only caught by a second reviewer. This
register exists so that the next such claim is caught by a *process*, not by
luck.

---

## 2. The register

Legend — **Cadence**: `event` (re-checked on a named trigger) · `quarterly` ·
`release` (re-checked before each release) · `milestone` (re-checked at a named
phase gate).

| ID | Claim | Verification source | Cadence / trigger | Last verified | Consequence of silent drift |
| **F-26** | **Every production schema-changing upgrade holds a verified pre-migration recovery snapshot, and refuses to migrate without one (S-11-INV).** | **NOT VERIFIED. F-26 is OPEN and S-11 is not implemented.** **AMENDED 2026-10-17 (A-009): the trust-me APIs are gone, which removes the specific mechanism this row cited but does not close the finding.** `MigrationRunner::run(bool)`, the `snapshot_verified_by_caller` parameter on `migrate`, the `snapshot_verified` parameter on `open_and_migrate`, `MigrationError::NoSnapshot`, and both `SqliteAuditJournal::migrate(&Connection)` / `SqliteApprovalLedger::migrate(&Connection)` helpers **no longer exist in the source**, so the six entry points this row named are not reachable by those names. The four `security_state.rs` callers now go through `migrate(path)` and recover through `migration::recover_from_snapshot`, with tests driving both production constructors to a genuine mid-migration failure and asserting the restored `schema_meta`, `audit_log` and `spent_approvals` state. Gate **G16** refuses the one remaining unprotected path (`migrate_ephemeral`) in production source and is exercised in 16 directions by G13. **Still open:** F-26b and F-26c (hard-link alias, ADR-0058 — approved 2026-10-14 and implemented in source; the focused Windows identity suites have since run on a hosted Windows runner — A-019 — and the finding remains open on its residual window), and S-11's wider specification. **AMENDED 2026-10-17 (A-011): the public-schema-SQL route described by that residual gap is now closed and G16 also refuses production schema DDL — but F-26 remains OPEN**, because `orxnud-store` still publishes live `Connection` values and G16 is lexical enforcement, not a type-system guarantee. The original 2026-10-14 text follows, retained because it records what was measured.**

The snapshot *mechanism* is implemented and separately covered: `Backup::take` uses SQLite's online backup API (`backup.rs:164`), `verify_impl` runs `PRAGMA integrity_check` and requires `schema_meta` (`backup.rs:258`), `verify_against_source` compares against the source (`backup.rs:229`), `migrate` verifies-or-takes and restores on failure (`migration.rs:396`). **The invariant is not, because `run(snapshot_verified: bool)` trusts the boolean** (`migration.rs:299`) rather than requiring a snapshot to exist, and **six production entry points reach it**: `task_service.rs:170` (`migrate(path, false)`, correct); `security_state.rs:92`, `:116`, `:270`, `:290` (all `.run(true)`); and `migration.rs:468` `open_and_migrate`, which forwards an unverified caller boolean straight into the trusting API. Two of the four (`SecurityState::migrate`, `Ledger::migrate`) take only `&Connection` and therefore **cannot** snapshot as written. `Ledger::open` is reachable in production at `daemon/src/lib.rs:908`. **Existing coverage does not reach any of them**: the single test of the snapshotting path is `migration.rs:1137`, and no test drives a production entry point. **A second, distinct defect was measured on 2026-10-14.** `Backup::restore` rewrites the main file but never neutralises `state.db-wal`/`state.db-shm` (`backup.rs:351`). Measured against the real mechanism: the production path (restore while the runner's connection is open) is **safe**, but replaying a **stale `-wal`** beside a restored main file makes **post-snapshot data resurface — deterministically, 3/3 repeats** — while `PRAGMA integrity_check` returns **`ok`**, `schema_meta` still reads the pre-snapshot version, and `Backup::verify` still passes. SQLite's salt check does not prevent it, and structural post-restore checking is therefore **proven insufficient**. The invariant this forces is **S-11-RESTORE** in ADR-0057: sidecar removal is a *precondition of the restore*, and the post-restore guarantee must be **logical**. **The two halves are now tracked separately and the dependency is hard.** S-30 (`S-11-RESTORE`)
owns the restore defect; S-11 owns the six entry points. **S-11 is blocked on
S-30** and must not claim safety until S-30's five acceptance criteria hold — a coordinator whose
rollback can return `Ok(())` while restoring the wrong state would make its own safety claim
false. Both are P1; the split is scope and test boundary, not severity. D-S11-a is approved,
D-S11-b approved in principle, D-S11-c measured.

**Update 2026-10-14: S-30 is now implemented and its five acceptance criteria are met — see
A-007. F-26b is nonetheless recorded as still open**, on the grounds A-007 sets out: the
invariant is enforced within one process only, and a failed restore after a stale log was
folded in leaves post-snapshot data absorbed rather than discarded. It fails closed rather than
reporting success, but that is not a clean rollback and this row does not claim it is.
**S-11 is not unblocked by this**, and S-29 remains blocked behind S-11 (§6.4). | **event:** any change to `MigrationRunner`, `Backup`, `Store::open`, `open_and_migrate`, or any function that calls `migrate(`, `migrate_ephemeral(` or `Backup::take`; and on any change to gate **G16** or to `scripts/rustscan.py`'s test-region rules, which that gate depends on; and on any change adding a persisted table, column, `CHECK` constraint or task-state value, which is gated on S-11 (§6.4) | 2026-10-17 (**A-009 applied; confirmed still open**) | **High.** A migration failure on a production upgrade leaves a half-applied schema and the only copy of the user's data with no verified way back. Four of six entry points cannot produce one even on request. |

|----|-------|--------------------|-------------------|---------------|---------------------------|
| **V-01** | **MCP spec revision is `2026-07-28`; the protocol is stateless; Sampling/Roots/Logging are deprecated with a ≥12-month window; Tasks is an extension** | `https://modelcontextprotocol.io/specification/latest` and the versioned changelog at `/specification/2026-07-28/changelog` | **event:** any new revision date on the latest page; plus quarterly | 2026-09-30 | **High.** A new revision may reintroduce sessions, change the Tasks extension, or move a deprecation to removal. Our MRTR mapping and our stateless-safety argument (ADR-0010) both depend on it. |
| **V-02** | **SQLite minimum bundled version is ≥ 3.51.3** (WAL-reset corruption fix) | `https://www3.sqlite.org/releaselog/3_51_3.html`; WAL semantics at `https://sqlite.org/wal.html` | **release:** verify the bundled `SQLITE_VERSION_NUMBER` at build time; **event:** any new SQLite release note mentioning corruption | 2026-09-30 | **Critical.** Below 3.51.3 the task table can corrupt under our exact multi-connection write workload. Enforced by a build-time assertion (ADR-0006). |
| **V-03** | **SQLite `synchronous=NORMAL` does not survive power loss; `FULL` is required on the task connection** | `https://sqlite.org/wal.html` | **event:** any WAL documentation change; re-assert in the durability test | 2026-09-30 | **Critical.** The entire power-loss guarantee (TP-7) rests on it. |
| **V-04** | **Rust stable is 1.98.1; MSRV floor is 1.98.1** | `rustc --version`; the MSRV table in `02-technology-evaluation.md` §3.1 | **quarterly** + on any dependency bump | 2026-09-30 | **Medium.** `sqlx` needs 1.94 and `egui` 1.95; our floor is only 3–4 minor versions above the tightest. A silent MSRV rise would force a floor decision. |
| **V-05** | **Node 24.21.0 ("Krypton") is the current LTS line; Node 26.x is `lts=false`** | `https://nodejs.org/dist/index.json` (the `lts` field); the LTS schedule page | **event:** a new LTS codename appears; **quarterly** | 2026-09-30 | **Medium.** The frontend build runtime is pinned to an LTS line. When Krypton leaves maintenance, the toolchain ADR-0031 must be revisited. |
| **V-06** | **TypeScript 7.0.2 is latest stable; Svelte supports it via `svelte-check --tsgo` with TS6 co-installed; `svelte-check` 4.7.6** | `https://registry.npmjs.org/typescript/latest`; the `svelte-check` tarball's `README.md` **and `bin/ts-version-check.js`**; `svelte-language-server` | **event:** a new `svelte-check` major/minor; TS 7.1 shipping the stable API; any change to the peer range | 2026-09-30 | **High.** Getting this backwards again would pin a superseded compiler for a year. **Read the tool's source, not just its peer range** (ADR-0005 amendment). |
| **V-07** | **Tauri 2.12.0 is current stable; its Linux native dependency set is unchanged** | `https://tauri.app/blog/`; `crates.io/api/v1/crates/tauri`; `https://registry.npmjs.org/@tauri-apps/cli/latest` | **event:** a Tauri 2.x release; **release:** re-verify the Fedora native deps before packaging | 2026-09-30 | **Medium.** A dependency change breaks packaging silently — we would not find out until a build fails. |
| **V-08** | **Tauri 2's WebView memory cost is ~80–150 MB on Linux** | **No authoritative source exists.** Must be measured by us. | **milestone:** Phase 1, on ≥ 3 distributions | *unmeasured* | **Medium.** This is a *budget*, not a claim. If it is materially higher, ADR-0002's GUI decision must be revisited (Slint is the documented fallback). |
| **V-09** | **Windows requires Authenticode; MSI; MSVC; WebView2; long-path awareness; reserved-filename sanitisation** | `https://learn.microsoft.com/` (MSVC, WebView2, code signing, DPAPI, Task Scheduler) | **event:** any Microsoft packaging/signing policy change; **milestone:** Phase 1 | 2026-09-30 | **High.** Certificate procurement has external lead time (ADR-0026). A policy change discovered late delays a release. |
| **V-10** | **`sherpa-onnx` 1.13.8 is active, Apache-2.0, with first-party Rust bindings and a 1–3 week release cadence** | `crates.io/api/v1/crates/sherpa-onnx`; `https://github.com/k2-fsa/sherpa-onnx` | **quarterly** + on a >6-week release gap | 2026-09-30 | **High.** It is our *default* local ASR engine. A cadence break stalls a headline capability. |
| **V-11** | **`ort` has never released 2.0 stable (newest stable 1.16.3, 2023-11-12; newest is `2.0.0-rc.13`)** | `crates.io/api/v1/crates/ort` | **quarterly** | 2026-09-30 | **Medium.** Affects `parakeet-rs` (optional ASR engine). Not load-bearing — `sherpa-onnx` is the default. |
| **V-12** | **`playwright-rs` 0.19.0 is the live crate; the crate named `playwright` is a dead 2022 fork; there is still no official Playwright-for-Rust** | `crates.io/api/v1/crates/{playwright-rs,playwright}`; `https://github.com/microsoft/playwright/issues/18266` | **quarterly** + on reaching 1.0 | 2026-09-30 | **Medium.** Naming trap plus bus-factor 1. Affects the optional browser capability only. |
| **V-13** | **WebDriver BiDi is a W3C Working Draft, not a Recommendation; Safari has no implementation** | `https://www.w3.org/TR/webdriver-bidi/`; `https://wpt.fyi/results/webdriver/tests/bidi` | **event:** BiDi reaching Recommendation status; **quarterly** | 2026-09-30 | **Low** for us — we deliberately deferred BiDi. Would trigger ADR-0015 revisiting. |
| **V-14** | **Chrome 136+ ignores `--remote-debugging-port` against the default profile** | `https://developer.chrome.com/blog/remote-debugging-port`; the Chromium CDP README | **event:** any change to Chrome's remote-debugging restrictions | 2026-09-30 | **Medium.** Determines that the browser capability must own a dedicated profile. If relaxed, we could reconsider (but probably still would not). |
| **V-15** | **Professional-UI GUI grounding accuracy ≈ 61.6 % (ScreenSpot-Pro family); the original paper's headline was 18.9 %** | `https://arxiv.org/abs/2504.07981`; the UI-TARS and RegionFocus papers | **event:** a published model exceeding ~95 %; **quarterly** | 2026-09-30 | **Medium.** Justifies accessibility-tree-first grounding. Above ~95 % we would reconsider visual grounding as primary. |
| **V-16** | **Telegram API ToS §1.5 prohibits using Telegram-obtained data for AI development/deployment** | `https://core.telegram.org/api/terms` | **event:** any change to the API Terms | 2026-09-30 | **High (product).** Determines that the Telegram adapter is notification-output-only. **Requires legal review, not just a doc read** (Q-OPEN-01). |
| **V-17** | **Discord self-bots are categorically forbidden (⇒ termination) and soliciting a user token is prohibited** | `https://discord.com/guidelines` §14; the Platform Manipulation Policy; the Developer Policy | **event:** any policy change | 2026-09-30 | **High.** Hard constraint on the messaging capability. |
| **V-18** | **WhatsApp Cloud API forbids "personal, family, or household purposes"; the 3P Agent platform is beta and undocumented** | `https://www.whatsappbusiness.com/policy`; the WhatsApp Business ToS; the "Terms of Service for Use of Third Party Agents" | **event:** 3P Agents reaching GA **with public developer docs** | 2026-09-30 | **Medium.** Gates whether WhatsApp is ever implemented. |
| **V-19** | **Signal publishes no API; `signal-cli` self-declares a 3-month support window** | `https://signal.org/docs/`; `https://github.com/AsamK/signal-cli` | **quarterly** | 2026-09-30 | **Low.** We refuse Signal. Would only change if Signal shipped an official API. |
| **V-20** | **Piper is GPL-3.0; Coqui/XTTS is CPML (non-commercial + viral); `canary-1b` is CC-BY-NC-4.0; openWakeWord weights are CC-BY-NC-SA** | The respective `LICENSE` files, the HF model-card `license` field, and the crate/repository licence | **release:** re-audit before any model or voice component ships; **event:** any upstream licence change | 2026-09-30 | **Critical (legal).** A silent licence change would make a shipped binary non-compliant. Enforced by the model-licence registry (ADR-0019). |
| **V-21** | **`apalis-sqlite` sets `PRAGMA synchronous = OFF` and has no stable release** | `src/lib.rs` of the published crate; `crates.io/api/v1/crates/apalis-sqlite` | **event:** a stable 1.0 release, or a PR adding a durability knob | 2026-09-30 | **Medium.** Closes ADR-0007's contingency (Q-OPEN-02). A stable release alone does **not** reopen it — TP-7 must also pass. |
| **V-22** | **`croner` documents Vixie-compatible DST semantics; `jiff` provides correct DST arithmetic** | `https://docs.rs/croner/` (DST section); `crates.io/api/v1/crates/{croner,jiff}` | **quarterly** + on a major bump | 2026-09-30 | **High.** DST correctness is a correctness property (TP-8), and `croner` is the only Rust cron that documents it. |
| **V-23** | **The Rust task-scheduler ecosystem's viable options are `croner` and `cron` only** | `crates.io/api/v1/crates/{croner,cron,clokwerk,job_scheduler,tokio-cron-scheduler}` | **quarterly** | 2026-09-30 | **Medium.** If `croner` is abandoned we have no documented-DST alternative. |
| **V-24** | **PostgreSQL, Redis, Kafka and Kubernetes are absent from the personal install** | `rpm -q`; the deployment profile definition | **release:** assert the dependency manifest contains none | 2026-09-30 | **Medium.** This is the property that makes the product lightweight; drift is silent and cumulative. |
| **V-25** | **Core-only idle RSS < 60 MB; core-only binary < 40 MB; core-only cold start < 150 ms** | No external source. Measured by our own harness: `scripts/measure-v25.sh` + `crates/orxnud-daemon/tests/v25_measure.rs`. | **milestone:** CI on every commit (reported, not gated — see the variance column); re-baseline per release | **met on the measured host**, with limits recorded | **High.** These are the budgets that make the lightweight promise honest, and until now a regression was invisible. **Definition:** "core-only" is the `orxnud` binary with **no provider**, serving on its local socket — daemon + local IPC + SQLite engine + policy + audit + identity boundary + core task lifecycle. `--provider-scripted` is deliberately not used. A regression was invisible without measurement; now it is not, which is the point of closing this row. **Method:** release profile (thin LTO, codegen-units 1, panic=abort, strip=symbols), rustc 1.98.1, x86_64-unknown-linux-gnu on a 16-core i5-12500H / 15.3 GiB / btrfs-on-LUKS-NVMe host, bundled SQLite, measurement databases on a **verified non-memory-backed** filesystem. **Cold start** is timed to the daemon *answering a request*, not to `exec`, because `Runtime::start` does durable state + engine + bind before anyone can be served. **Results (N in brackets):** binary **7,492,472 B = 7.15 MiB** stripped, 18.7% of budget; idle RSS **9.11 MiB**, 15% of budget; cold start **p50 81.9 ms / p99 82.6 ms** [30], 55% of budget; IPC request **p50 90.8 us** (connect 13.8 us) [2000]; durable create **p50 2.07 ms**, claim 2.42 ms, propose 2.32 ms, complete 26 us [150]; sustained **454 commits/s** [500]; Tier-1 sandboxed execution **p50 67.8 ms** [12]. Idle daemon: 20 threads, 21 fds, **0 child processes**. **Variance:** binary size exact; cold start ~0.2%; RSS ~1%; IPC ~17% (noisy). Binary size and the dependency graph are gated; the noisy measurements are reported. **Dominant costs, from evidence:** sandbox isolation at 67.8 ms is **30x** a durable commit and dominates interactive latency; durable writes cost ~2.1 ms each, confirming V-30's `synchronous = FULL` figure; and **86% of idle RSS is file-backed**, so the RSS and binary-size budgets are substantially the same quantity -- growing the binary grows idle RSS nearly one-for-one, and there is no separate heap problem. **The unstripped build of the same source is 48.8 MiB and would fail the 40 MB budget**, so the stripped number is the one compared, stated explicitly because it is a decision. **Gated architecture, not numbers:** six static checks in `tests/v25_architecture.rs` hold one TLS implementation, no telemetry exporter, a local store rather than a database client, and no GUI/server framework in the core. **Limits, stated rather than implied:** (1) this host has 16 cores and NVMe, so the budgets' "modest baseline 2c/4 GiB" column is **not** verified; (2) every figure is page-cache-warm, because `drop_caches` needs privileges this environment lacks -- the favourable direction, and it is said so; (3) hosted CI reports rather than gates, because a runner that is occasionally slow must not teach engineers to ignore the number. Resource *ceilings* are not duplicated here -- `tests/governed_path.rs` already observes the real cgroup, and all 24 of its tests pass on this host including kernel-enforced memory, wall-clock, output-cap and descendant containment. |
| **V-30** | **`synchronous = FULL` costs ~8–14× `NORMAL` per commit on this machine: ~2.3 ms vs ~0.2 ms** | `crates/orxnud-task/tests/measurements.rs::insertion_throughput_with_synchronous_full_is_usable`, on btrfs-over-LUKS, Rust 1.98.1, SQLite 3.53.2 bundled | **milestone:** re-measure per release; **event:** a storage or filesystem change | 2026-09-30 | **High.** This settles **Q-OPEN-17**. The ratio varies run to run (7.3×–14.3× observed over four runs) because the `NORMAL` baseline is small and disk-scheduling-noisy, so the **magnitude** (~2.3 ms) is the reliable figure and the ratio is a range, not a number. FULL is affordable for a personal daemon at roughly 430 state transitions/second, which is far above what one user generates — but it is *not* affordable as a default for anything batch. Measured on an encrypted btrfs volume, which is a pessimistic case; an SSD without encryption would be materially faster. The transition-latency budget in docs-05 is < 5 ms and a fenced commit measures 2.2–3.4 ms, so the headroom is roughly 30–55% and not comfortable. See V-35. **Default stays FULL** (ADR-0006 invariant 1). The `NORMAL` mode exists and is tested, and choosing it requires an ADR, because ADR-0008's revisit condition says *"demote the cheapest-to-lose region, never weaken the task table."* |
| **V-31** | **Durability cannot be measured on tmpfs: `fsync` is a no-op there** | `/tmp` is `tmpfs` on this host; measured `fsync`-only cost 3 µs vs ~2.3 ms on btrfs. `measurements.rs` first reported FULL and NORMAL as **1.0× identical** | `fs.stat -f -c %T`, `/proc/mounts`, and the ratio in the same test | **release:** any harness that measures durability must assert its filesystem | 2026-09-30 | **High.** This is the failure mode where a measurement *confirms the wrong thing*: on tmpfs the harness would have "shown" that `synchronous = FULL` is free, which is the opposite of the truth. `measurements.rs` now refuses to run on a memory-backed filesystem and names `ORXNUD_MEASURE_DIR` as the override. Any future durability benchmark must do the same. |
| **V-32** | **The Phase 2 engine passes all twelve ADR-0029 properties against the *unmodified* Phase 1 harness** | `cargo test -p orxnud-task --test conformance_production`; `crates/orxnud-task/tests/conformance_production.rs` calls the same `run_suite` the trivial fixture uses | **milestone:** every change to `conformance::properties` or `conformance::schedule` | 2026-09-30 | **Critical.** ADR-0029's whole claim is that the contract is implementation-independent. Verified by: the harness was not edited; the suite is called from a second test binary with a different engine; and a deliberately broken engine is asserted to produce a *non-clean* report, so the suite is known to have teeth against this engine rather than merely agreeing with it. |

| **V-33** | **A fresh install could not start; only production wiring found it** | `orxnud-daemon/src/task_service.rs::open` was the first caller of `MigrationRunner::migrate`; `Backup::verify` rejected the snapshot of an unmigrated database | `orxnud-store/src/migration.rs::migrating_a_brand_new_database_succeeds`, and `Backup::verify_against_source` | **release:** any change to the migration or backup entry point | 2026-09-30 | **High.** Every Phase 2 migration test drove `MigrationRunner::run`, which trusts its caller's snapshot claim and never takes one — so the snapshot path had no coverage until startup used it. It failed on a brand-new database: `Backup::verify` rejected a snapshot with no `schema_meta`, on the sound grounds that restoring it would erase a user's data, which is the wrong target when there is no data yet. The first migration could not run, so the daemon could not start on any machine where OpenRayNux had never run. Emptyness is now judged relative to the source. The lesson recorded for its own sake: **a helper used only by production code has no test coverage until production calls it.** |
| **V-34** | **The "verified snapshot has data" guard was documentation, not code** | `Backup::verify` computed `total_rows` and returned it; nothing compared it. `BackupError::Empty` now refuses a snapshot whose `schema_meta` exists but is empty | `orxnud-store/src/backup.rs`, `an_emptied_snapshot_of_a_real_database_is_still_rejected` | **release:** any change to snapshot verification | 2026-09-30 | **High.** The comment claimed "a row count, so *verified* means *has the data we expected*" — and the code did not do it. Found while fixing V-33, in the same function, because the fresh-install fix made the emptiness question unavoidable. Two guards, both now enforced and both tested in both directions: absent `schema_meta` is refused, and present-but-empty is refused, while an empty snapshot of an equally empty source is accepted. |
| **V-35** | **`synchronous = FULL` costs ~2.3 ms per state transition, consuming 45–70% of the < 5 ms budget** | Re-measure per release; the headroom is thin enough that a slower disk makes the budget the binding constraint | `crates/orxnud-task/tests/measurements.rs` | **milestone:** if a transition p99 exceeds 5 ms, this is the first thing to re-examine — and ADR-0008 requires the decision to demote a cheaper region rather than weaken the task table | 2026-09-30 | **High.** See V-30 for the measurement. Recorded separately because the *risk* is distinct from the *number*: A fenced commit measures 2.2–3.4 ms across runs, so the budget is not generous, so this belongs on the re-measure list rather than being considered settled. |

| **V-36** | **`CapabilityInvocation` was forgeable from JSON; the type-level policy boundary did not hold** | `orxnud-domain/tests/compile_fail/invocation_cannot_be_deserialised.rs` (with recorded `.stderr`), plus the standalone-crate proof in ADR-0034 | **release:** any change to `orxnud-domain`'s serde derives on authority-bearing types | 2026-09-30 | **Critical.** The type derived both `Serialize` and `Deserialize` with private fields, and a derived `Deserialize` writes private fields without a constructor — so `PolicySeal`, `AuthorisationProof`, and policy evaluation were all bypassed. Demonstrated, not theorised: a crate outside the workspace built an invocation from a JSON literal and printed `FORGED OK ... risk=Low policy_version=forged` with no policy and no human. ADR-0012's claim that this "is not *possible*" was false, and ADR-0034 corrects it. Found by asking what each dispatcher stage would do to a forged value **before** writing the dispatcher — stage 6 (credential resolution) would have handed real credentials to a fabricated `Human` actor. Fixed by removing the derive and introducing `CapabilityRequest` as the only capability-shaped type that accepts external data. Verified with teeth: re-adding `Deserialize` fails the compile-fail test. |
| **V-37** | **A derived `Deserialize` is a constructor, and private fields do not make it an authority boundary** | `serde` docs: `Deserialize` is a mechanism for constructing a value from external data. `CapabilityRequest` *does* derive it, deliberately | review any serde derive on a type carrying authority, risk assessment, policy version, approval digest, or credential handle | 2026-09-30 | **High.** The generalisable rule, recorded because V-36 will recur in another form. The asymmetry is the point: `Serialize` on an authority-bearing type is a disclosure risk a caller must consciously own (audit, hashing); `Deserialize` is an authorisation bypass no caller should be able to perform. Enforced by the same compile-fail mechanism, and by the structural rule that ingress converges on `CapabilityRequest` — one untrusted representation, one authorisation pipeline. Also: authority-bearing types must not be persistence types either, or the storage layer restores the same confusion. |

| **V-38** | **`Serialize` on `CapabilityInvocation` is retained under review, not declared permanently safe** | `orxnud-domain/src/invocation.rs`; ADR-0034 | **review trigger:** any new use of serialising an invocation — a wire type, an event payload, a log line, an MCP payload, or a persistence DTO | 2026-09-30 | **Medium.** `Serialize` cannot *forge* authority, but it can *expose* authority-bearing metadata (actor, policy version, approval digest, task) across a boundary that the type was not meant to cross. Asymmetric with `Deserialize`, which was removed outright (V-36): serialising authority **out** is a disclosure risk a caller must consciously own, deserialising it **in** is an authorisation bypass nobody should be able to perform. Not changed now, because the current code has no actual unsafe serialization path — the only consumer is the audit chain's canonical hashing, which is intentional. Recorded as a review invariant rather than a fix. Permitted uses: audit representation, canonical hashing, diagnostics explicitly designed to expose it. Forbidden: JSON-RPC DTO, generic event payload, log serialization, MCP payload, untrusted message, persistence DTO. If the projection discipline turns out to need policing at more than one call site, the likely end state is a dedicated `InvocationView` / `InvocationDigestInput` projection rather than relying on every future caller to pick the right one of two derives. |

| **V-39** | **Approvals were documented as single-use and were not enforced** | `orxnud-policy/src/engine.rs` (`consumed_approvals`, `DenialReason::ApprovalAlreadyUsed`); `an_approval_is_single_use`, `a_consumed_approval_is_refused_for_any_retry`, `a_consumed_approval_cannot_authorise_a_second_dispatch` | **milestone:** any change to approval validation or the digest | 2026-09-30 | **High.** ADR-0027 and control S6 both state approvals are single-use. Nothing implemented it: the digest check answered "is this the approved operation?", and nothing answered "has this approval already been used?" A record is a value, and a value can be presented twice — so a retry could inherit an approval, which ADR-0027 forbids outright. Found by the bypass suite, not by reading the code. **A first version of the unit test was itself toothless**: it called the consumption setter directly and passed with the consumption *deleted* from `authorise`. It now drives `authorise`, and deleting the one-line insert turns three tests red across two files. Generalisable: a test that calls the mechanism under test's collaborator is testing the collaborator. |
| **V-40** | **Capability contract points 4 and 6 are unproven, by construction** | `crates/orxnud-capability/tests/contract.rs` records them as `declared_only`, and `the_declaration_only_points_are_named_explicitly` asserts exactly 4 and 6 appear there | **milestone:** Tier 1+ subprocess isolation -- FIRED, re-read 2026-10-05; and **release:** any change to `tests/contract.rs`| 2026-10-05 | **High.** "No undeclared filesystem or network access" needs a real sandbox; "a disabled capability leaves no residue" needs a real process. An in-process fixture can observe neither, so ADR-0009's 10-point suite is **8 points proven, 2 declared**. The harness states this rather than claiming full coverage, and a test fails if either point is silently promoted to `proven` — which is what stops a future change from quietly turning a documentation gap into a false assurance. **This is a known, recorded gap, not a passing criterion.** Re-read because its trigger fired, and the answer is that the claim survives: Tier-1 subprocess isolation now exists in quantity, yet `tests/contract.rs` still records exactly points 4 and 6 as `declared_only` and still asserts that set. That is deliberate and is not an oversight -- the contract harness is an in-process fixture and cannot observe a namespace or a process, so promoting those points would be a false assurance. The evidence that *does* exist lives in `tests/isolation.rs` and `tests/read_text_real.rs`, which is a different harness with a different subject. Recorded so the next reader does not read the unchanged entry as an unread one. |
| **V-41** | **The governed dispatch path is single-writer, so it cannot be parallelised** | `Dispatcher` holds `&mut PolicyEngine`; ADR-0006 documents one writer | **release:** if multi-writer dispatch is ever required, this changes the design rather than the tests | 2026-09-30 | **Medium.** Recorded because "test concurrent dispatch" invites a test that fakes concurrency. The honest answer is structural: `&mut PolicyEngine` means `Dispatcher` is neither `Sync` nor shareable, which is the single-writer guarantee as a type. The concurrency suite therefore tests what *is* concurrent — repeated approvals racing for one authorisation, budget ceilings under many attempts, audit-chain linkage across many appends, and guard release after an adapter panic — and asserts the single-writer property as compile-time fact. No actor runtime or broker was added (ADR-0024 rejects one). |

| **V-42** | **A Phase 2 concurrency test was load-sensitive and passed by luck** | `orxnud-task/tests/durability.rs::n_workers_sharing_a_file_produce_exactly_one_winner_per_task`; failed once under whole-suite `nextest` load and passed 5/5 in isolation | `is_retryable` on `EngineErrorKind`; the fixture now retries a retryable conflict and panics on a non-retryable one | **release:** any test that ignores a `Result` from a concurrent operation | 2026-09-30 | **Medium.** The test spawned six writers and did `if let Ok(Some(row)) = e.claim_task(..)`, discarding errors. A `SQLITE_BUSY` that lost the five-second busy-timeout race therefore vanished silently, so fewer than 12 tasks were claimed and the assertion blamed the engine for a scheduling artifact. It only surfaced because G9 runs the whole suite in parallel — the load was the trigger, not the cause. A real worker retries a retryable conflict, so the fixture now does, using the **existing** `EngineErrorKind::is_retryable` classification rather than an invented policy. Five consecutive whole-suite runs green afterwards. Worth noting the shape: the failure looked like a Phase 2 regression in a Phase 3 change, and it was neither. |
| **V-43** | **Approval is consumed before execution, so a post-authorisation failure burns the approval** | `PolicyEngine::authorise` consumes the digest as part of permitting, before `dispatch` reaches stage 5 | **milestone:** Phase 4/5 -- FIRED (Phase 4a and 4b delivered 2026-10-01); still undecided, re-read 2026-10-05| 2026-10-05 | **Medium.** Security-safe: burning early is fail-closed, so the failure mode is an extra approval prompt rather than an unauthorised action. But it is a real usability cost, and the alternative is worse. A failure *after* authorisation and *before* the side effect — capability resolution, credential acquisition, adapter lookup — consumes an approval that produced nothing. With three such stages between the burn and the effect, a user retrying a credential-store outage re-prompts for an action they already approved. The alternative (burn after execution) reintroduces exactly the replay window single-use exists to close: two concurrent dispatches could both pass the check before either burns. **Not changed in Phase 3**, because fail-closed is the correct default when the semantics are unspecified. Phase 4/5 must decide this explicitly and test it, rather than inheriting it by accident. The clean resolution is probably a *reservation* distinct from a *consumption* — reserve at stage 3, consume at stage 7 — but that needs its own replay analysis and is not a Phase 3 change. Re-read 2026-10-05 because its trigger fired and no decision was recorded, which is a register failure rather than a code one. `PolicyEngine::authorise` still consumes the digest before dispatch reaches stage 5, so the semantics are unchanged and untested-by-decision. The behaviour is now better characterised than when this was written: with the approval digest at **v3** and `step_no` bound into it (V-83), a burnt approval is also scoped to one logical step, so a multi-step task cannot inherit a sibling step's consent. The single-step liveness cost is unchanged and still real. Still not fixed: the clean resolution remains a *reservation* distinct from a *consumption*, which needs its own replay analysis. |
| **V-45** | **A measurement reported a sandbox escape that did not happen** | `crates/orxnud-platform-sandbox/src/linux.rs` module docs; ADR-0035 | **release:** any liveness check on a sandboxed process | 2026-09-30 | **Critical.** The Phase 4 research spike concluded that a detached, `SIGTERM`-ignoring grandchild escaped `--unshare-pid --die-with-parent`, `--unshare-pid`, and `--die-with-parent`, and reported Phase 4 BLOCKED on that basis. **The check was wrong**: liveness was tested by looking for the grandchild's PID in the host's `/proc`, but the helper had reported the PID it saw *inside* its new PID namespace, and `3` on the host is an unrelated process. Re-measured by watching an on-disk heartbeat advance: `--unshare-pid --die-with-parent` contains it, 5 of 5 runs under both `SIGTERM` and `SIGKILL`; the other three combinations do not. **Scope of this claim: the exact OpenRayNux sandbox topology in `build_command` — `--unshare-pid` *and* `--die-with-parent` together, the supervisor signalling `bwrap`, no `--share-pid`, no privilege retained, PID 1 of the namespace being `bwrap`'s own child.** It is **not** a general statement about bubblewrap, and **not** a guarantee for a different flag set: the three other combinations in the same matrix do not contain. Anyone changing a namespace flag must re-run `isolation.rs`'s containment test before the containment claim survives. The blocker was an artefact. **The generalisable lesson: a liveness assertion must distinguish a live process from a stale artefact.** `os.path.exists` and a fixed PID both fail that; an advancing heartbeat does not. This is the same shape as V-31, where a benchmark on tmpfs confirmed the wrong thing. |
| **V-46** | **cgroup mechanism and governed path PROVEN on Linux, with limit validation added; Windows NOT_PROVEN** | `crates/orxnud-platform-sandbox/src/{cgroup,linux}.rs`; `crates/orxnud-capability/tests/governed_path.rs` | **Mechanism (commit 1ef7eb3, mutation-verified):** `memory.max` 64 MiB with `memory.events max` 914 refusals; `pids.max` 8 with `pids.events max` 3 refused forks against 40 attempts; `cpu.max` throttled, not terminated; `cgroup.kill` 2 members -> 0 across a three-level subtree; dedicated-child invariant V-55. **Governed path:** the runner creates a dedicated child, writes ceilings before spawning, joins the supervisor via `sh -c 'printf $$ > cgroup.procs; exec bwrap'` (membership is inherited at `fork`, so adopt-after-spawn leaves pre-forked work unconstrained), then *verifies* membership from `cgroup.procs`. Observed: `memory.max=50331648` on a child strictly below base, payload present as a member, `leftover=0`; with a 16 MiB ceiling a bounded 64 MiB page-touching workload could not retain its request while `memory.current` stayed under the ceiling. **Refusal:** a required control the host cannot establish refuses with the backend invoked **zero** times; a required control with no budget is refused as an incomplete policy, before the backend is consulted (see ADR note below). **Mutation:** removing the cgroup join fails 3 governed tests and *fails closed* (refusal, no fallback). **NOT_APPLICABLE (ADR-0036):** governed `cgroup.kill` teeth are not separable on Linux -- `bwrap --unshare-pid --die-with-parent` already reaps descendants, so removing the runner's `cgroup.kill` leaves the suite green. The PID namespace is the load-bearing tree-lifetime mechanism and `cgroup.kill` is a deliberate redundant backstop; `cgroup.kill`'s independent teeth are proven in the mechanism suite, which has no PID namespace. No artificial mutation will be built to separate redundant mechanisms. | **milestone:** Phase 4b -- Windows Job Object equivalence | 2026-10-01 | **Partial, deliberately not promoted to complete.** **PROVEN:** the cgroup mechanism, independently and by mutation. **PROVEN:** the governed path uses it -- the dispatcher reaches the runner, the runner owns the cgroup, and the actual supervisor is a verified member. **PROVEN:** resource-policy completeness semantics -- `requirement` stays a prerequisite and `budget` a concrete ceiling (V-56); a required control with no budget is refused rather than given an invented default, because the backend must enforce policy and not create it. **PROVEN (this change): resource-limit validation and fail-closed setup.** Every externally supplied limit is now validated against boundaries *measured* on this host by writing the value and reading the kernel's answer back: `memory.max` is signed, so anything at or above `i64::MAX` is stored as the literal `max`; `pids.max` accepts `1..=4194304` (`PID_MAX_LIMIT`); `cpu.max` accepts quota `1000..=17592186044415` us and period `1000..=1000000` us. Five fail-open paths were found by measurement and closed: (1) `cpu_cores` of `NaN`/`0.0`/negative was silently **dropped** (`NaN > 0.0` is false), so a *required* CPU ceiling ran with no CPU ceiling and nothing recorded the gap; (2) `cpu_cores` of `inf`/`1e300` saturated `as u64` to `u64::MAX`, which the kernel stores as `max` -- a requested ceiling silently became *unlimited*; (3) `memory_bytes` of `u64::MAX` did the same, verified by readback `"max"`; (4) a kernel `EINVAL` was reported as "this host does not delegate these controllers", sending an operator to debug a delegation that was working -- `ResourceMiss` now carries a `ResourceMissKind` that separates `ControllerUndelegated` (`EPERM`) from `ValueRejected` (`EINVAL`); (5) `Resource::Required` with **no** ceiling named ran the payload unbounded and reported `unproven: []` -- a required guarantee silently absent, which is now refused as incoherent. Additionally, a control-write failure leaked its cgroup directory (only the "controller missing" branch cleaned up); verified on this host that a rejected write leaves the directory present, so those accumulated in the shared base. All failure paths now remove it. **Mutation-verified:** restoring the silent drop and disabling the fail-open guard fails 5 tests; removing the write-failure cleanup fails 1; making execution cgroup names collide fails the concurrency test. **Concurrency proven:** 6 threads create 6 cgroups with distinct ceilings, each reads back its own `memory.max`, and each owner's removal leaves the others intact. **Also corrected:** `create` no longer re-probes for a base while validating against `self.availability` -- two independent probes could place a cgroup under one base and configure it from another's answers. **PROVEN (review follow-up): placement precedes execution.** Distinct from "membership is verified", which only shows the process eventually joined: the helper's *first* instruction on entry allocates and touches memory (`mem-hog`), and the observer reads the execution cgroup's own `memory.events`. Any work done before placement would be charged to a different cgroup and would not appear here. Measured: 36-103 refused allocations recorded against the execution cgroup from a payload whose first act was to allocate, against a 32 MiB ceiling. Mutation-verified: making the join shell not write `$$` fails the test. The remaining window -- instructions executed by the joining shell between `fork` and its write -- belongs to `/bin/sh`, not to attacker-controlled code, which has not started; `bwrap` is not exec'd until after the write. The window is therefore small rather than zero, and no claim is made that it is zero. **Corrected in review:** `memory.max` was documented as a "hard address-space ceiling". It is not: it limits the cgroup's charged memory usage, so a process may still reserve a very large virtual address space inside it. A reader taking it for `RLIMIT_AS` would conclude that huge reservations are prevented, which this control does not do. **Decided in review: sub-page memory budgets.** `memory.max` is page-accounted, and measured here `1 -> 0`, `4095 -> 0`, `4097 -> 4096`. A 1-byte budget is therefore stored as a *zero* ceiling -- `u64::MAX -> max` in miniature, where the caller is told one thing and the kernel enforces another. Measured: a fresh process joining a cgroup with `memory.max = 0` is OOM-killed (`oom_kill 1`) before doing any work. Round-up was rejected because it would *widen* the requested budget; round-down-and-document was rejected because the documented and effective values would differ silently. Values below one page are now **refused**, which is the only option where what the caller was told cannot differ from what the kernel enforces. `memory.swap.max = 0` deliberately stays valid: "no swap at all" is a real policy, and rounding a swap ceiling down to 0 produces the policy that was asked for, whereas rounding a memory ceiling down produces one that cannot be met. **Follow-up, deliberately NOT in this change:** `scripts/run-resource-tests.sh` and `docs/07`, `lib.rs` asserted "this host delegates no cgroup controllers". That was true for one host and false for another -- measured 2026-10-02, the Phase 4 host's `user.slice/user-1000.slice/user@1000.service/app.slice` delegates memory, swap, pids, cpu and `cgroup.kill`, and the enforcement suite passes natively. Delegation is per-host, so those files now report what a host actually has instead of asserting a remembered answer. **Recorded, not changed -- portability limitation, not a V-46 failure:** the `1..=4194304` and `1..=1.75e13` bounds were measured on one host and are encoded as constants, so a host with a different `PID_MAX_LIMIT` would need them re-measured and validation would then *refuse* a value that host would accept. That fails closed and is therefore safe, but it is a portability wart: the validator uses Host A's discovered bounds on Host B. Deriving the bounds from the target kernel at runtime is the proper fix and is deliberately not attempted here, because it means probing the hierarchy's limits rather than stating them. `Isolation requirements (ADR-0036):** `NOT_APPLICABLE` for governed `cgroup.kill` teeth. **Recorded architecture (not changed here):** stage order is `CREDENTIAL -> SANDBOX`, so a required-resource refusal necessarily *follows* credential resolution. The guaranteed invariant is that the backend is never invoked, so no subprocess exists and no credential material is bound into any environment. Claiming 'credential lookup never occurs' would be a false claim about this architecture; changing the order is a separate ADR. **Corrections applied in review:** rejected implicit `DEFAULT_MEMORY_BYTES`/`DEFAULT_PROCESSES`/`DEFAULT_CPU_CORES` in the backend; replaced an unbounded memory adversary (which exhausted the host twice during mutation experiments) with a 64 MiB bounded page-touching workload and `memory.current`/`memory.events` evidence, with no OOM kill required; removed a second fixed-name cgroup probe from `linux.rs`; fixed `helper_path()` to select the newest *executable* helper (it sorted by name and took index 0, i.e. usually a stale build, making a governed test pass vacuously via a silent `noop` fallthrough). |
| **V-47** | **Descriptor hygiene is proven, but its teeth-check is inconclusive on this host** | `isolation.rs::the_supervisor_leaks_no_descriptors_into_the_sandbox` compares against an unsandboxed baseline | **release:** a CI runner whose stdin is not already null | 2026-09-30 | **Medium.** The test asserts the sandboxed child holds no *more* extra descriptors than the same helper run unsandboxed. Absolute counts are wrong: `bubblewrap` leaves one of its own behind (`/proc/<ns-init>/fd`). But mutating `Stdio::null()` to `Stdio::inherit()` does **not** fail the test here, because this runner's stdin is already null, so inheriting it adds nothing observable. The property is asserted and the limitation is recorded rather than hidden; a runner with a real stdin would make the mutation fail. The other five mutations all produced failures (see below). |
| **V-48** | **All five Phase 4a mechanisms were verified by deliberate mutation** | `--clearenv` removed → 2 failures; `--unshare-net` removed → 1; output cap removed in the reader → 1; `--` separator removed → 18; stdin inherited → inconclusive (V-47) | **release:** any change to `build_command` or the reader | 2026-09-30 | **High.** The brief asked for adversarial mutations and the results are reported rather than summarised. Two of the six mutations found nothing: the stdin one for an environmental reason, and an earlier attempt that mutated the *reporting* of the output cap rather than its *enforcement* — a reminder that a mutation must break the property, not its description. Removing `--die-with-parent` additionally revealed a genuine hang: the supervisor blocked forever on reader threads whose pipes were held open by a surviving descendant, which is now fixed by a bounded join (`join_bounded`). |

| **V-49** | **A required sandbox guarantee is refused; there is no unsandboxed fallback** | `AvailableGuarantees::check` → `Refused(GuaranteeUnavailable)`; `BwrapRunner::run` refuses before `Command::spawn`; asserted by `a_spec_with_nothing_granted_starts_no_process_for_an_ungranted_capability` and `a_spec_demanding_os_enforced_resources_is_refused_on_this_host` | **milestone:** Phase 4b — the dispatcher integration must preserve this | 2026-09-30 | **Critical.** The invariant: *every Tier-1 execution request is rejected when a required sandbox guarantee cannot be established; there is no "best effort" fallback to unsandboxed execution.* `bwrap` missing yields `MechanismMissing`, not a run without isolation — an unsandboxed capability has no isolation at all, which is worse than no capability. Relaxation exists but is explicit (`accepting_best_effort_containment()`), named in the diff, and recorded in `ExecutionResult::unproven` so an audit record can state the gap rather than imply otherwise. Phase 4a's evidence for this is negative-path only: it proves refusal, not that a *governed* execution path consumes it, because no such path exists yet. |
| **V-50** | **CLOSED by V-51 -- the sandbox **is** reachable from the dispatcher** | `orxnud-platform-sandbox` has no consumer; `grep -rn SandboxRunner crates/` finds only its own tests | **closed:** superseded by V-51| 2026-10-05 | **High.** Recorded as an explicit gap rather than an omission. The full governed path — `Dispatcher → execution contract → sandbox supervisor → Tier-1 subprocess → result → Verification → Audit` — does not exist, so Phase 4a proves a boundary that nothing yet enforces. A later execution path could bypass it accidentally, which is precisely the failure the Phase 3 exit criteria were written to prevent. Phase 4b must wire it with synthetic adapters only and prove no bypass exists. **Nothing is registered and nothing runs unsandboxed today**, so no capability is currently at risk; the risk is architectural drift, not an active exposure. Re-verified 2026-10-05 and closed. Its stated verification source was `grep -rn SandboxRunner crates/ finds only its own tests`, and that command now returns `crates/orxnud-capability/src/subprocess.rs:37,84,103,299` and `governed_path.rs:984,1342,1346` -- the entry was disproved by its own evidence and had never been re-read, which register rule 2 exists to prevent. V-51 is the closure. |
| **V-54** | **A Tier-1 `Subprocess` capability cannot fall back to in-process execution — MUTATION-VERIFIED** | `crates/orxnud-capability/src/dispatch.rs:905-977`; the arms' bodies swapped, `Subprocess` left carrying the in-process body. `governed_path`: **10 of 16 FAILED**, restored **16 passed**. Repeated twice (plus a narrow single-test run): identical every time | **release:** any change to the execution arms in `dispatch`, to `CapabilityAdapter::tier`, or to `with_execution` | 2026-09-30 | **High.** Three enforcement layers, now distinguished and all three demonstrated. **(1) STRUCTURALLY ENFORCED** — a `Subprocess` adapter has no in-process implementation: the shipped adapters' `invoke` returns an error without performing the effect, and the governed-path test adapter panics, so an in-process route surfaces as a loud failure rather than a silent unsandboxed execution. **(2) MECHANICALLY GATE-ENFORCED** — gate G2 rejects `Command::new` anywhere in `orxnud-capability`; verified by injection (exit 1, named message). **(3) MUTATION-VERIFIED** — swapping the two match arms' bodies makes 10 governed-path tests fail, with the primary mechanism reported by the suite itself: `Tier-1 adapter invoked in-process: the sandbox route was bypassed`, and a Tier-1 capability with no sandbox returning a `DispatchOutcome` where `SandboxRefused` was required. The mutation touched production code only — 45 lines, one file, no test, assertion, error text or documentation changed — and compiled cleanly, so it was a behaviour change and not a build break. The two earlier failed attempts (V-54's prior state) had relabelled an arm without swapping bodies; recorded because the fix was to *locate the exact branch and its boundaries first*, not to retry harder. |
| **V-51** | **Tier-1 execution now runs through the governed path; a sandboxless Tier-1 capability is refused** | `crates/orxnud-capability/tests/governed_path.rs` (16 tests, real subprocesses) | **release:** any change to `dispatch`, `subprocess`, or the sandbox contract; fired 2026-10-05 (`dispatch.rs`, `isolation.rs`, and the daemon `Runtime` all changed)| 2026-10-05 | **Critical.** Closes V-50. `CapabilityAdapter::tier()` returns `InProcess` or `Subprocess`; a `Subprocess` adapter has **no** in-process route: the shipped adapters' `invoke` returns an error instead of performing the effect, and the governed-path test adapter panics if the sandbox branch is bypassed. `with_execution` is the only way to enable subprocess execution; there is deliberately no setter taking a program and arguments, which would be the `dispatcher -> direct subprocess` bypass. Refusals are counted, not inferred from timing: a policy, budget, credential or capability-resolution refusal reaches the backend **zero** times. The `ExecutionContract` carries no credential and no `SecretRef`, because a contract is logged and audited. **Scope:** proved on this host with `bubblewrap`. Windows remains unverified (V-29). Re-verified 2026-10-05. `governed_path` is now 24 tests rather than 16, `read_text_real` adds 12 more against a real sandboxed read, and `cli_e2e` drives the whole loop through the shipped binaries. The claim is unchanged and still true: a `Subprocess` adapter has no in-process route, and a host with no namespace guarantees refuses before a process exists. |
| **V-52** | **cgroup v2 controls are writable in a delegated container; end-to-end enforcement is NOT yet proven** | `scripts/run-resource-tests.sh`; `memory.max`, `memory.swap.max`, `pids.max`, `cpu.max`, `cgroup.kill` all WRITABLE; `cgroup_kill_terminates_a_member_that_forked_a_descendant` PASSES | **milestone:** directory selection inside the test image | 2026-09-30 | **High.** Partial progress on V-46, and recorded as partial rather than promoted. **Proven:** the controls are writable where cgroups are delegated, and `cgroup.kill` terminates a member's descendants -- the property a signal cannot offer. **Not proven:** memory/pids/cpu *enforcement* end to end, because the cgroup directory the probe selects inside `rust:1-bookworm` is not one it can create children in, so the suite reports NOT_PROVEN there. `alpine` was separately verified to accept a subdirectory at the hierarchy root, so the remainder is directory selection, not a missing kernel capability. Two host facts worth recording: `--cgroupns=host` is required, because Docker's private cgroup namespace makes PID spaces disagree and `cgroup.procs` writes fail with ENOENT on an obviously-correct path; and the own-cgroup path is not always creatable, so discovery falls back to the hierarchy root rather than reporting "no delegation" in an environment that delegates. **A-034 repaired the lane's nextest/coverage execution and removed its stale selector; this does not change this row's end-to-end verdict.** |
| **V-53** | **A resource ceiling is required per capability, not by blanket default** | `ExecutionContract::require_resource_ceilings`; `spec_for` maps it to `Resource::Required` or `Resource::Observed` | **release:** any change to the contract's defaults | 2026-09-30 | **Medium.** A blanket `Required` default would refuse every Tier-1 capability on a host without delegated cgroups -- fail-closed in form, but a sandbox that never runs in practice, and pressure to weaken the default later. The distinction is per capability: something that cannot safely exceed a limit sets `true` and is **refused**; something that can sets `false` and receives supervisor-side observation, recorded in `ExecutionResult::unproven`. Fail-closed is preserved where it belongs -- the *host* never silently degrades a limit the caller asked for. |

| **V-55** | **The cgroup base is a parent, never the execution's home** | `CgroupV2::is_dedicated_child`; `resources.rs::an_execution_lands_in_a_dedicated_child_cgroup` | **release:** any change to `own_cgroup` or `CgroupV2::create` | 2026-09-30 | **Critical.** The phrase "falls back to the hierarchy root" was ambiguous and is now a checked property. Discovery may resolve the base to the cgroup hierarchy root (V-52), which is safe **only** because `create` always builds `base/orxnud-<name>`, writes limits to that child, and adopts processes into that child. Nothing ever writes a control to the base. Writing `memory.max` or `pids.max` on the shared base would throttle or kill processes OpenRayNux does not own, so `CgroupV2` now retains its `base` and exposes `is_dedicated_child()`, and a test asserts the execution directory is strictly below it and that the base carries no limit. **Reviewed rather than assumed** — the original wording would have been the basis for a wrong claim. |
| **V-56** | **Resource requirement and resource budget are separate, and the rule is in the contract** | `ResourcePolicy { required, budget }`; `a_requirement_is_not_a_budget`; applied in `spec_for` | **release:** any change to the resource rule | 2026-09-30 | **High.** A requirement is a precondition (`memory isolation or it does not run`); a budget is a per-invocation ceiling (`this invocation may use 64 MiB`). The deterministic rule, encoded in the contract rather than inferred by the dispatcher from what the host happens to offer: ```capability requires control X + X cannot be established -> REFUSE``` ```capability requires nothing + budget X unenforceable -> PROCEED, record the gap``` Replacing the earlier single `require_resource_ceilings: bool` with an explicit requirement list removes the temptation to read one field as both meanings. Recorded coarsening: any required control makes the request `Required` because the sandbox crate models resource enforcement as one switch, so a capability needing only `pids.max` is refused on a host offering `pids.max` but not `memory.max`. Coarse and safe beats fine and surprising. |

| **V-27** | **`cargo-deny` 0.20 removed `[licenses] deny`** — the copyleft prohibition is now expressed by the *absence* of copyleft from `[licenses] allow` | `cargo deny check licenses` on this tree; the tool's own error output (`error[deprecated]`) | **release:** re-read the tool's config schema | 2026-09-30 | **Medium.** ADR-0006/ADR-0019 forbid GPL/AGPL/NC. If a future `deny.toml` reintroduces a `deny` key, cargo-deny will *error* rather than silently ignore it — the failure is loud, but only if someone reads it. `scripts/ci-gates.sh` G8 fails on any cargo-deny error. |
| **V-28** | **The twelve Phase 1 gates actually pass on this tree** | `scripts/ci-gates.sh` (exit 0), run locally against Rust 1.98.1 | **milestone:** every commit in CI; **event:** a toolchain or dependency bump | 2026-09-30 | **High.** The gates are the Phase 1 deliverable (docs-13 §5). A gate that silently stops running is worse than a gate that fails, so G12 skips loudly when no release tag exists rather than passing vacuously. |
| **V-29** | ****Windows: all 16 crates compile for MSVC and the platform-neutral suites pass on a hosted Windows runner; the sandbox still has no Windows backend and a Tier-1 execution is refused there rather than degraded**** | `cargo check -p <crate> --all-targets --target x86_64-pc-windows-msvc`: clean for `orxnud-domain`, `orxnud-protocol`, `orxnud-config`, `orxnud-obs`, `orxnuctl`, `orxnud-platform-fs`, `orxnud-platform-sandbox`, `orxnud-platform-secrets`, `orxnud-platform-notify`; the `orxnud-platform-sandbox` `windows-portability` CI lane; mutation check: a type error planted in the `not(target_os = "linux")` arm fails the MSVC build and not the Linux build, so the Windows path is compiled, not dead | **release:** the Windows lanes report the result -- green on run 37343986458 (2026-10-05), and again on run 39611931128 (2026-10-21, commit 6034d89, runner `windows-2025`), where the MSVC workspace check and the focused native-identity suites also ran and passed (A-019); **milestone:** any change to `platform::host_backend`, `SandboxRunner`, `spec_for`, or a platform crate's MSVC reachability| 2026-10-05 | **Scope, and what is deliberately still NOT proven.** The original V-29 was a single fact: the MSVC check was blocked *on this development host* by a missing C toolchain (`cc-rs: failed to find tool "lib.exe"`), not by a code defect. That remains true for the six crates behind bundled SQLite (`store`, `task`, `policy`, `audit`, `capability`, `daemon`) and no Rust-level error was observed in any of them. What has changed is that the Windows claim is no longer a single undifferentiated open item Reconciled 2026-10-05, and the entry was materially wrong before. It accounted for **15 of 16** crates -- `orxnud-platform-ipc` appeared nowhere in this file at all -- and it asserted that no Rust-level error had been observed. Both were false, and a hosted runner is what showed it. Five Rust-level MSVC defects were found and fixed across `9609892`, `3928e75`, `92808e4` and `1721761`: `Inner` declared only under `#[cfg(unix)]` in `platform-ipc`; `PermissionsExt` used unguarded in `orxnud-daemon`; three daemon *test* binaries naming `std::os::unix::net::UnixStream`; Linux-kernel tests in the sandbox lib; and two errno helpers left dead by that gating. The middle one is the instructive one -- gate **G3** greps for `cfg`, not for a platform API, so unguarded `std::os::unix` passed G3 and broke MSVC, which is this entry's own recorded "consequence of drift" arriving on schedule. **Corrected count: 16 of 16 crates**, 11 verifiable on a C-toolchain-free host and the remaining 5 (`store`, `task`, `policy`, `capability`, `daemon`) verifiable only on a runner with a real MSVC toolchain. **Still NOT PROVEN, and unchanged in substance:** Windows *isolation*. No Job Object or AppContainer backend exists, `host_backend()` binds the refusing `UnsupportedRunner` there, and a Tier-1 execution is refused rather than degraded. The portable core is now genuinely portable -- the mutation check proving the Windows arm is compiled rather than dead still holds -- but portability is not isolation. |

**PROVEN (compile-time, cross-checked):** the sandbox crate's platform dispatch is a real abstraction rather than a Linux import behind a portable name. Before this work `orxnud-capability` imported `linux::BwrapRunner` directly, so a Windows build would have bound a Linux backend and adding one would have required a `cfg` in a crate gate G3 forbids. `spec_for` also tested `program.starts_with('/')` for absoluteness, which is correct on Unix and refuses *every* Windows program (`C:\\...` is absolute and does not begin with `/`); it now uses `Path::is_absolute`, which was **measured** to be the identical predicate on Unix (19 inputs, 0 divergences) and correct on Windows.

**PROVEN (behaviour, on Linux):** a host with no sandbox backend reports `AvailableGuarantees::none()` and refuses every spec — including one that had relaxed every guarantee — with `MechanismMissing`, so the dispatcher's refusal happens before a spec is built, before a credential resolves, and before any process is created. `UnsupportedRunner` is the backend `host_backend()` binds off Linux, so this test is the Windows shape proved on a Linux host.

**NOT PROVEN, and deliberately so:** Windows *isolation*. Job Objects, AppContainer and Windows resource limits remain unimplemented (ADR-0035), which is why `host_backend()` returns the refusing runner there. A Windows backend would need `windows-sys` and `unsafe`, neither of which can be compiled or exercised on this host, so writing one here would have meant asserting enforcement that was never observed — precisely the failure this register exists to catch. **NOT PROVEN:** the Windows-native tests (`governed_path`, the sandbox integration suites, `measurements`) are Linux evidence and are excluded from the Windows lane with a stated reason each; they still **compile** for MSVC, which is what `cargo check --all-targets` proves.

**Consequence of drift:** a future change that hard-codes a Linux mechanism in the portable core, or that reintroduces a POSIX spelling of a path question, would not be caught by the Linux gate set — G3 only greps for `cfg`, not for a Linux type name. The Windows MSVC check and the new `windows-portability` lane are what catch it, and neither runs on this host. |

| **V-26** | **`libxdo.pc` on Fedora declares `/usr/local` prefixes that are wrong** | `/usr/lib64/pkgconfig/libxdo.pc` | **event:** a Fedora packaging change | 2026-09-30 | **Low.** Cosmetic; we do not feed its cflags to a compiler. |
| **V-57** | **The task engine's concurrency-budget check is outside the claim transaction; single-writer ownership is what makes it safe** | `crates/orxnud-task/src/engine.rs::claim_task_id` reads `live_leases` *before* `repo().claim_specific(...)` opens `BEGIN IMMEDIATE` | **release:** any change that lets a second writer reach a `DurableEngine`, or any move of the budget check | 2026-10-03 | **Medium.** The check-then-take shape is a TOCTOU on its face, and it is deliberate: it is the structure `claim_task_at` already used, kept identical rather than "improved", because correctness here rests on ADR-0006 single-writer plus the runtime's single `Mutex` around `(Daemon, Secrets, TaskService)` — two claims cannot interleave, so nothing can slip between the count and the take. Preserved as-is in the targeted-claim slice. The risk is that this is now load-bearing on *ownership* while reading as a transaction concern: a second writer — a second runtime, a background scheduler thread, a future IPC server per connection — would let the budget be exceeded with no error and no log. Nothing enforces the single-writer assumption at the type level. Do not "fix" the ordering without also recording why the new ordering is safe. |
| **V-58** | **4 of the 5 sandbox network-isolation tests do not fail when `--unshare-net` is removed** | Mutation: disabling the `argv.push("--unshare-net")` in `crates/orxnud-platform-sandbox/src/linux.rs` fails only `a_child_cannot_connect_outwards_without_a_grant`; `a_child_cannot_reach_the_host_network_even_though_it_may_bind_a_socket`, `a_child_cannot_resolve_dns`, `a_granted_network_removes_the_namespace_...` and `a_socket_bound_in_the_namespace_is_unreachable_from_the_host` all stay green | **milestone:** before any test is relied on as evidence of network isolation | 2026-10-03 | **Medium.** Not a sandbox defect — the mechanism is independently verified (see V-46) and the sandbox was *proven healthy* during the fixture repair. Two causes, both pre-existing. (1) `a_child_cannot_reach_the_host_network...` asserts only `stdout.contains("RESULT")`, accepting PASS or FAIL on purpose; its own comment records that as a deliberate correction, since a netns does not prevent `bind(2)`. (2) `a_child_cannot_resolve_dns` passes for a *filesystem* reason: the sandbox tmpfs root binds `/usr /lib /lib64 /bin /sbin` and **not** `/etc`, so `/etc/resolv.conf` is absent and resolution fails regardless of the netns. So the suite has exactly one netns-sensitive network test. Strengthening the others is a separate task and must not be done by weakening assertions. |
| **V-59** | **`request_cancel` refuses a `paused` task although `is_legal_transition` allows `Paused → Cancelled`** | `crates/orxnud-store/src/task_repo.rs::request_cancel` returns `Ok(())` for any state where `TaskState::is_terminal()` holds, and `is_terminal` includes `Paused` (`crates/orxnud-domain/src/task_state.rs:171`); but `is_legal_transition` maps `Paused => matches!(to, Running \| Cancelled)` (`task_state.rs:386`) | **release:** any change to `is_terminal` or to the transition relation | 2026-10-03 | **Low, and deliberately not changed.** The implementation refuses **more** than the transition relation requires, which is the fail-closed direction: a task that cannot be cancelled cannot be wrongly cancelled. Found while exposing cancellation over IPC, by reading the implementation rather than its comments — the CLI surface makes the question "which states can be cancelled?" one a user can now actually ask. Either `Paused` should be removed from `is_terminal` (it is a resting state, not an end) or `Paused → Cancelled` should be dropped from the transition relation; changing either alters established engine semantics, so it is recorded rather than fixed. Until then `paused` tasks are uncancellable and this is the documented, deliberate answer. |
| **V-60** | **`Verifier` could not see the invocation's parameters, so a deterministic capability could only be verified against itself** | `Verifier::verify(&self, execution, at_ms)` received no input; `AdapterBundle::verifier()` returns a per-capability singleton (`crates/orxnud-capability/src/dispatch.rs`) | **release:** any change to the `Verifier` trait | 2026-10-03 | **High, and fixed.** For a capability whose whole effect is a function of its input, the only independent verification route is to recompute the answer from that input. Without it, a verifier can inspect the adapter's output and nothing else, so it returns `Verified` for any well-formed output — including a wrong one. `verify` now also takes the validated `params`, which reach it already normalised by policy and via the actor-free view. The three-way `Verified`/`Refuted`/`Undetermined` model is unchanged; the verifier gained the *information* it needed rather than any new way to conclude. Independence is bounded and the bound is documented in `crates/orxnud-capability/src/text.rs`: the verifier and adapter use structurally different algorithms, so a shared *implementation* defect is caught, but a shared *misreading of the contract* would not be — the contract is the shared input, and for a pure function that is inherent. Mitigated by stating the contract in module docs and pinning each case in tests. |
| **V-61** | **`BudgetLedger::permits_all` is conjunctive, so per-risk ceilings cannot express "only Low may spend"** | The engine checks one cost against **every** declared ceiling (`permits_all`/`charge_all`, `crates/orxnud-policy/src/engine.rs`). Verified by running the daemon: funding `cost:low` and zeroing `cost:medium`/`high`/`critical` refused the Low-risk capability, naming `cost:critical` as the ceiling that bit | **milestone:** before any per-risk budget is configured | 2026-10-03 | **Medium.** Four per-risk ceilings read as four independent permissions and are one conjunctive constraint on a single number, so the intuitive configuration ("fund the cheap scope, zero the rest") silently refuses everything. The failure is loud at runtime and silent in the source. The shipped budget is therefore a single `with_global` ceiling. This does **not** widen authority: a declaration, a grant covering the data class, and — for High and above — a single-use digest-bound approval are all still required, and a global ceiling supplies none of them. Worth stating because the natural next change is "give each risk class its own budget", which would look like a refinement and would instead couple the scopes. |
| **V-62** | **Production dispatch stamped every audit record `at-ms: 0`, which also made approval expiry vacuous** | `crates/orxnud-daemon/src/runtime.rs::dispatch` passed a literal `0` as `now_ms`. That value is not only recorded — `Dispatcher::dispatch` forwards it to `authorise_for_dispatch` (which compares an approval's `expires_at_ms` against it), to `Verifier::verify`, and to the stage-9 completion record. Observed live before the fix: both records of a `text/word-count` dispatch carried `"at-ms": 0` | **release:** any change to the daemon's dispatch call, or to how `now_ms` reaches `dispatch`** | 2026-10-03 | **High, and fixed.** Two independent harms. (1) *Audit:* a journal whose every timestamp is `0` orders records by sequence alone and cannot answer "when", which is most of what an audit log exists for — and approval expiry and any future time-based policy would read it as authoritative. (2) *Authorisation:* `expires_at_ms` compared against `0` can never be in the past, so **every approval verified regardless of age** — the single-use/time-boxed part of the approval model was inert while looking enforced. The second harm is the serious one and it was silent: nothing errored, and the low-risk capability that exposed the timestamps is precisely the one that needs no approval, so no visible behaviour changed. Fixed by reading the wall clock inside the governed lock, immediately before `dispatch`, via `orxnud_task::clock::SystemClock` — the crate whose module doc claims to be the single `SystemTime::now()` in the tree, so no new time source was introduced. Pinned by `a_dispatch_is_audited_with_a_real_wall_clock_instant` (asserts every stamp lies inside the interval the dispatch ran in, is non-decreasing, and is unchanged by a restart) and mutation-verified: restoring the literal `0` fails it. Note `crates/orxnud-daemon/src/task_service.rs:356` reads `SystemTime::now()` directly, so that "single source" claim was already untrue — see V-64. |
| **V-63** | **The approval digest was computed over a constant `{}` while the adapter ran the real parameters** | `crates/orxnud-daemon/src/runtime.rs::dispatch` passed `NormalizedParams::canonical("{}")`, discarding `ActionRequest::params` (`crates/orxnud-domain/src/invocation.rs:53`), which is the value the adapter and verifier actually receive (`invocation.rs:392`) | **release:** any change to how `NormalizedParams` is derived for a dispatch, or to `canonical_params` | 2026-10-03 | **High, and fixed — the more serious of the two dispatch defects.** `dispatch` receives the parameters twice, once raw inside `ActionRequest` and once normalised as `NormalizedParams`, and nothing in the dispatcher can detect that the second does not describe the first. So one approval would have covered *every* invocation of that capability: a user could approve `{"to":"alice"}`, have the digest verified, and have `{"to":"attacker@evil.test"}` execute — with all nine stages reporting success. Latent today only because the sole shipped capability is Low-risk under a standing grant, so no digest is ever compared; it becomes live the instant a High-risk capability exists. Fixed by deriving the parameters from the action at a single named seam (`approval_params`) via `orxnud_policy::canonical_params`, which sorts object keys recursively. The sort is explicit rather than inherited from `serde_json::to_string` on purpose: serde_json is built without `preserve_order`, so its `Map` is a `BTreeMap` and would already have sorted — relying on that would make every approval digest depend on a feature flag in a `Cargo.toml` nobody reading `digest.rs` would look for. Array order is deliberately **not** normalised, since `["a","b"]` and `["b","a"]` are different arguments. Pinned by 5 tests in `orxnud-policy` that fail against the placeholder (mutation-verified) plus a proptest for key-order invariance, and by 2 seam tests in `runtime.rs` proving the wiring. Honest limit: the key-order tests alone do **not** catch the placeholder — a constant is trivially order-invariant — so the load-bearing tests are the digest-*changes*-with-parameters ones. |
| **V-64** | **`orxnud-task::clock`'s claim to be the tree's only wall-clock read is already untrue** | `crates/orxnud-task/src/clock.rs:13` states "`SystemClock` is the single place that reads the wall clock, which makes it greppable: one file, one `SystemTime::now()`", but `crates/orxnud-daemon/src/task_service.rs:356` (`fn now_ms`) and `crates/orxnud-store/src/migration.rs:323` both call `SystemTime::now()` directly | **milestone:** before any time-dependent policy or approval expiry is relied upon** | 2026-10-03 | **Low.** Recorded because V-62's fix routes capability dispatch through `SystemClock` on the strength of that claim, and the claim is wrong: there are three direct clock reads, not one. Nothing is broken by it today — `task_service::now_ms` and `SystemClock` agree to the millisecond, and `migration.rs` stamps a one-time bootstrap. The hazard is future and specific: a change that needs the *same* instant in two subsystems can pick two sources, get values differing by a millisecond, and produce an off-by-one in a window comparison (`issued_at <= now < expires_at`) with no error anywhere. Worth collapsing to one source when time starts mattering structurally, and worth correcting the comment now that it is known to be aspirational. Not fixed here because both call sites are load-bearing established behaviour and this slice is about dispatch correctness. |
| **V-65** | **A `pids.max` of 1 makes every Tier-1 capability fail with an opaque `EAGAIN` from `bwrap`** | `ResourceBudget.processes` bounded the payload, but `pids.max` bounds the whole cgroup — which also holds the sandbox supervisor's own task tree. Measured on this host: `pids.max = 1` fails at namespace creation (`Creating new namespace failed: Resource temporarily unavailable`), `= 2` fails at `Can't fork for pid 1`, `>= 4` runs. The shipped `filesystem/write-text` budget originally requested `Some(1)` and every sandboxed invocation failed | **release:** any change to a Tier-1 capability's resource budget, or to how the supervisor is spawned | 2026-10-03 | **Medium, and fixed by understanding rather than by guessing.** The failure mode is genuinely nasty: it presents as a sandbox failure, is unaffected by anything the capability does, and is fixed by a number that looks arbitrary in the source. Two things are worth keeping from it. First, `processes` means *processes this invocation may use*, where "this invocation" includes the machinery that runs it — the tidier-looking `1` is the one that does not work. Second, the shipped value is `16`, not the measured floor of `4`: a ceiling set exactly at the floor turns a future sandbox that grows a task or two into a capability that fails for a reason nothing in the capability's source mentions. Discovered by probing the backend with the five limit combinations rather than by reading, because no amount of reading `write_text.rs` would have suggested that `1` was the problem. |
| **V-66** | **Tier-1 invocation parameters cannot reach a sandboxed child: `AdapterBundle::sandbox_plan()` took no invocation** | `crates/orxnud-capability/src/dispatch.rs` — `sandbox_plan(&self)` returned a constant `SandboxPlan`, and for `ExecutionTier::Subprocess` the dispatcher never calls the adapter's `invoke` (it executes the contract built from that plan). The only dynamic channel into the child was `CREDENTIAL_ENV`, injected by the backend for credentials | **milestone:** before any second parameterised Tier-1 capability | 2026-10-03 | **High, and fixed with the smallest change that works.** A parameterised Tier-1 capability was not implementable at all: the adapter is not consulted, so `dispatch` receives the parameters twice — raw in `ActionRequest.params` and normalised as `NormalizedParams` — and nothing could carry the first to the child. The alternatives were both worse than the defect. Passing data through the credential environment variable would put a payload somewhere that is specifically redacted for secrets and audited as credential-shaped. Writing a request file host-side *before* dispatch would create a filesystem side effect *before authorisation*, which is strictly worse than the bug this was found alongside. So `sandbox_plan` now takes `&CapabilityInvocation`: additive (the one Tier-0 bundle returns `None` and ignores it), two dispatcher call sites, one test impl, and the sandbox crate, verifier and stage order are all untouched. Worth stating plainly because it means the capability layer's plan interface was, until now, missing a parameter it structurally needed. |
| **V-67** | **`SandboxSpec` has no stdin channel, so Tier-1 parameters travel in `argv` and are visible in the host process table — OPEN, P0** | `filesystem/write-text` passes `--path` and `--contents` as arguments; `crates/orxnud-capability/src/subprocess.rs::spec_for` forwards `contract.args` to the sandbox command line; `crates/orxnud-platform-sandbox/src/linux.rs` renders every `spec.env` pair as an `--setenv K V` **argv** pair. **Cross-UID exposure demonstrated 2026-10-10, not inferred from file mode:** on the audit host a container sharing the host PID namespace and running as uid 12345 (`CapEff 0`, same user namespace inode `user:[4026531837]` as the uid-1000 target) **read the target's `/proc/<pid>/cmdline` successfully**, recovering the sentinel argv bytes. Controls in the same run: writing `/proc/<pid>/cmdline` was **denied** (so `0444` is the operative constraint for writes), and reading `/proc/<pid>/environ` was **denied** (`0400`, owner-only) — the credential path is distinguishable from the payload path only because `spec.env` becomes argv. **Condition — this is host-dependent and must be re-measured, not assumed:** `/proc` is mounted `rw,nosuid,nodev,noexec,relatime` with **no `hidepid` option**, i.e. the default `hidepid=0`. `hidepid>=1`, or a `ptrace`-scoped hardened kernel, restricts cross-user process-directory access and would change the answer. `ls -l` mode alone is **not** evidence of a cross-UID read and is recorded here only as supporting context | **release:** any **payload-carrying or credential-carrying** Tier-1 capability; and **governance:** none may ship until the stdin transport is verified — re-read on any change to `SandboxSpec`, `spawn_supervisor`, `write_text.rs`, or the credential-environment path. The prior trigger, *"any Tier-1 capability whose parameters are sensitive"*, was too narrow: it would not have fired for `write-text`, whose contents are a workspace payload rather than a secret | 2026-10-10 | **P0, OPEN — not mitigated.** Reconciled 2026-10-10 against the independent audit (finding F-10) and its validation, and against the remediation plan (R-1, S-02/S-17). **The earlier characterisation of this row as "Low for this capability" was wrong and is withdrawn.** It judged the exposure by whether the bytes are secret; the actual exposure is that **any local uid can read this user's process table for the life of every `write-text` execution**. **Current exposure:** the shipped `filesystem/write-text` passes its payload as process arguments, so it is readable through `/proc/<pid>/cmdline` for as long as the execution lives. This has **not** been fixed. **Governance restriction, in force now:** no new payload-carrying or credential-carrying Tier-1 capability may ship until the stdin transport (plan slice **S-17**) is verified against its stated acceptance criteria. That is a **governance decision recorded here as R-1 — it is not enforced by any runtime check, CI gate, or configuration in this repository.** **Verification boundary — recording this restriction does not fix the runtime.** The interim
control (plan slice **S-02**) **is implemented and verified as of 2026-10-10**, and it is
**containment of reachability for the default posture, not a mitigation of the exposure**.
What was built: `AdapterBundle::argv_payload` has **no default** and returns
`ArgvPayload::{None, Content { implementation_bound }}`, so every bundle must declare what it
places in `args`; the dispatcher refuses such a bundle at stage 5 — **before** credential
resolution and before any process exists — with `DisabledReason::ArgvPayload`, surfacing as the
distinct code `argv_payload_exposure_refused` rather than a generic `capability-disabled`; and
`daemon/status` plus the startup banner disclose the exposure class, the affected capability,
the refused/permitted split and `status: OPEN`, with the field **absent** rather than `null`
when nothing is exposed.

**Two corrections this row now carries, both narrowing an earlier overstatement.**
*Cross-UID readability is host-dependent and is not claimed generally.* `/proc/<pid>/cmdline`
is mode `0444`; that a **different** uid can *read* it was **demonstrated on the measured audit
host with the default `hidepid=0`**, and `hidepid>=1` or a `ptrace`-scoped hardened kernel
changes the answer. The disclosure says so rather than asserting it for every Linux host.
*No payload-size number is published.* The earlier `Some(131072)` is withdrawn: that figure is
Linux `MAX_ARG_STRLEN` (`32 * PAGE_SIZE`, including the terminator), which is **131072 on a
4 KiB page and 2097152 on a 64 KiB one**, and it is a host kernel constant rather than a bound
this implementation enforces — `write-text` puts the caller's `contents` there verbatim and
imposes no limit. The disclosure reports `implementation_bound_bytes: null`.

**ADR-0054 implemented 2026-10-10 — the payload half is fixed and measured; F-10 stays open.**
The Tier-1 payload no longer travels in `argv`. `write_text`'s plan carries only `--path` and a
transport-version flag; the body is a **framed** payload on the child's stdin
(`ORXNUD-STDIN/1` + `contents-length` + a bounded header cap), the supervisor writes it on a
dedicated thread and **closes stdin before waiting** (Decision 3a), and the helper refuses every
deviation. Verified on the production path, not on a copy of the rendering:
`the_payload_does_not_appear_in_the_bwrap_argument_vector` drives the shipped bundle through a
real policy engine and `dispatcher.dispatch`, renders the spec and the exact `bwrap` argv with
`BwrapRunner::argv_for`, and asserts the sentinel is absent — **that one assertion covers both of
R-1's command-line surfaces**, because the cgroup branch launches
`/bin/sh -c '… exec "$@"' … BWRAP <argv>` and the joiner shell carries the same vector.

**R-1's four conditions, checked individually rather than in aggregate.**

**The real sandbox lane was run end to end for the first time on 2026-10-11, and it is
green: 120 tests, 0 failures, exit 0.** `scripts/run-sandbox-tests.sh` inside the pinned
`rust:1-bookworm@sha256:114c7a44…` image, on the unprivileged uid with every capability
dropped. Per suite: `governed_path` 31/31, `read_text_real` 10/10, `write_text` **17/17**,
`orxnud-platform-sandbox --test isolation` 26/26, `cli_e2e` 36/36. The container's own
preflight is affirmative and is the positive Tier-1 evidence this lane exists to produce:

    RESULT: a Tier-1 capability can be sandboxed and executed here.
    shape:  NESTED user namespace -- the production configuration
    guarantees: visibility=true tree_lifetime=true resources=false
    tier1_executable: yes

`resources=false` is honest and load-bearing: cgroups are **not** delegated inside this
container, so resource-ceiling enforcement is not established here. That is what
`scripts/run-resource-tests.sh` is for, and it is why it is a separate lane.

`write_text` 17/17 is the end-to-end result for S-17: the framed payload was written,
closed and consumed by a real `orxnud-fswrite` inside a real `bwrap` sandbox — including
`bytes_arrive_exactly_with_nothing_interpreted`, `an_empty_file_is_the_requested_effect_not_a_
missing_one`, and `an_approved_write_reaches_the_sandbox_and_verifies_from_the_filesystem`.

**Running that lane for the first time exposed three real defects, none of them in S-17.**
1. `setpriv` changes the uid but not the environment, so the unprivileged run inherited
   `HOME=/root` and `cargo-nextest` died with `Permission denied` on
   `/root/.config/nextest/config.toml` — the lane aborted **before a single Tier-1 test ran**.
   `HOME` and the XDG directories are now set on the `setpriv` line.
2. `run-sandbox-tests-inner.sh` still selected `governed_path`, `read_text_real` and
   `write_text` with `--test`, but those are **modules inside `src/tests/`**, not integration
   binaries, so the build failed with `no test target named 'governed_path'`. They are now
   nextest **filters** on the module path. The same stale spelling had already been corrected
   once in `ci.yml`; this script was missed, and only an end-to-end run could find it.
3. `governed_path::v46::an_unexpressible_budget_is_refused_before_any_cgroup_or_process_exists`
   asserted that the refusal comes from *budget validation*, but on a host that cannot make
   cgroups `can_fulfil` refuses **first**, with a different message. It passed on a developer
   machine and failed in the container: it was measuring the environment, not the code. It now
   asserts the property both branches share — *refused before any cgroup or process exists* —
   and additionally that neither refusal reports a cgroup path.

1. **NOT MET.** The *payload* sentinel is absent from every readable `/proc` surface, measured
   live while a real sandboxed execution ran: `/proc` mount options
   `"rw,nosuid,nodev,noexec,relatime"` (no `hidepid` option), `cmdline` mode `444`, `environ`
   mode `400`, observed `cmdline = false`, `environ = false`. **The credential half is vacuous**:
   credential-bearing Tier-1 capabilities remain prohibited (ADR-0054 Decision 5), so there is
   no credential to carry a sentinel. The condition is **not satisfied** and must not be reported
   as if it were.
2. **MET.** `write_text`, `read_text` and `governed_path`: 65 tests, 65 passed — and now also
   inside the container, where `write_text` is 17/17 against the real sandbox.
3. **MET, with the recorded qualification.** `scripts/run-sandbox-tests.sh` completed end to
   end on a user-namespace-capable host: 120 tests, 0 failures, exit 0, with an affirmative
   preflight. This is the dedicated lane R-1 names, not a substitute for it. It was not run on
   a GitHub-hosted runner, which cannot create a user namespace and therefore cannot produce
   this evidence; the lane's own reporting on such a host would be `reduced coverage`, not
   isolation.
4. **NOT MET**, and cannot be while (1) is open.

**What the framing rules are worth, demonstrated.** A declared zero is a valid empty write; an
empty *stream* is refused and writes nothing (`an_empty_stream_is_refused_rather_than_writing_an_
empty_file`); a short body, trailing bytes, a duplicate or malformed length, an unknown protocol
and an over-cap header are each refused **with no file created**; 1,048,576 bytes exactly is
accepted and one more is refused before any process exists; the bound is counted in UTF-8 bytes,
proven by a payload that is under the limit in *characters* and over it in *bytes*. The
close-after-frame requirement is a negative test against a reader that never reaches EOF, and it
is shown to still complete once the stream closes, so it is measuring the missing EOF rather than a
reader that simply never terminates. 16 concurrent helper processes each receive their own body.

**Credential handling is unchanged and still open.** `SandboxSpec.env` renders as `--setenv K V`,
which is `argv`. ADR-0054 explicitly did **not** change this, and a stdin fix does not touch it.

**Design record, 2026-10-10 — no fix has landed.** The permanent correction is decided and written
as **ADR-0054**: the payload travels on the sandboxed child's stdin and never in `argv`, with a
1 MiB bound measured in UTF-8 bytes of the normalised `contents` that refuses rather than
truncates, a writer thread so the parent cannot deadlock, and a **versioned frame carrying the
expected payload length** so that a declared length of zero is a valid empty write while
missing metadata, an unexpected EOF, a length mismatch or excess trailing data are each
refused rather than written. Daemon/helper transport versioning is explicit, so an old helper
with a new daemon is refused rather than silently mismatched. Feasibility was **measured** on the development host before any edit — `bwrap`
forwards its own stdin to the sandboxed child, and 262144 bytes complete with no deadlock when
the child reads — and the cross-uid harness above was reproduced on that same host (`cmdline` read
by uid 4242 succeeded; `environ` denied). **AMENDED 2026-10-19: the transport change has
landed.** The framed-stdin implementation is in the tree (`orxnud-capability`'s `stdin_frame`
module, the 1 MiB bound, and `sandbox_plan` producing the framed payload), so the statement
that "no S-17 code exists" is no longer true and is corrected here. **The default refusal of
`filesystem/write-text` is unchanged and deliberate** -- ADR-0054 Decision 7 keeps it until
R-1's evidence conditions are met. Two consequences
recorded rather than smoothed over: `SandboxSpec.env` still renders as `--setenv K V`, so the
**credential** channel is unaffected by any stdin fix and credential-carrying Tier-1 capabilities
remain prohibited; and R-1's first condition requires a credential sentinel, which is not
reachable while no credential-carrying capability exists — so a payload-only pass would leave that
condition **vacuous**, not satisfied.

**What this is not.** The argv transport is unchanged *in the way this row measured it*: the
default posture still refuses the capability, and any execution permitted to run still
places its payload in the host process table for the life of the execution — **F-10 stays open
and this row is not evidence of containment.** **There is also no user-reachable way to grant
the exception:** the configuration key and environment variable that were briefly added have
been removed, and the one remaining route (a flag used by suites that spawn the real binary) is
compiled out of release builds. Granting it therefore requires a source-level decision, which is
*not* the plan's bounded owner approval — that mechanism does not exist. The owner decision is
**already recorded** in ADR-0055's owner-decision block (`docs/09-decisions.md:5822-5828`):
**keep credential-bearing Tier-1 capabilities prohibited**, authorize no generic credential
channel, and keep S-02's default refusal, F-10 and R-1 in force. This sentence records that
decision; it does not close V-67 or R-1, and it does not mark REM-001 resolved.

**Evidence.** `a_fully_approved_write_is_refused_by_default_and_writes_nothing` drives propose →
**real human approval** → execute against a daemon in the shipped default posture and asserts
both the named refusal and that no file was written (the approval is load-bearing: the gate is
at stage 5, so an unapproved request would be refused by policy and prove nothing);
`an_argv_payload_capability_is_refused_by_default_and_spawns_nothing` was demonstrated **failing
before the change** with `DispatchOutcome { execution: Succeeded(...), verification: Verified(...) }`
— the real helper ran — and passes after. Negative controls assert that `text/word-count` and a
no-payload Tier-1 bundle are unaffected, that the disclosure cannot be a constant, and that the
exposure text carries the `hidepid` condition. **Not claimed:** no mutation testing was run.

**Credential handling is a separate risk, and credential redaction does not mitigate this exposure.** `CREDENTIAL_ENV` remains the only channel carrying anything secret and is redacted throughout; that is a distinct and still-latent concern. It does **not** reduce this row: the payload is not a credential and never passes through the redacted path, and because `spec.env` is rendered as `--setenv K V` **argv pairs**, any bundle that populated `env` would place that value in the same world-readable `cmdline`. The two exposures must not be described as one mitigated problem. Adding a stdin channel means changing `SandboxSpec` and the supervisor; that change is specified but **unbuilt**. |
| **V-67 addendum (2026-12-10, Phase D.32)** | **Superseding disposition for the row above; original finding text retained unchanged.** (1) *Payload path:* the original demonstrated exposure (`--contents` in argv) is **eliminated** — S-17 framed stdin (`stdin_frame`, `write_text.rs` payload via `stdin_payload`, never argv) is in the current tree with regression tests (`s17_transport`, incl. `--contents`-absence assertion) passing in G9 and hosted sandbox lanes. (2) *Credential env path:* the dedicated `ORXNUD_TIER1_CREDENTIAL` transport (`CREDENTIAL_ENV` const, `stdin_credential()`, backend `spec.env` insertion, `redact_env` filter) is **removed** (Phase D.32, owner Option A; see OD-033). It had no production inserter and no consumer; ADR-0054 Decision 5 already prohibits credential-bearing Tier-1 capabilities. (3) *Generic env contract:* `spec.env` values still render as bwrap `--setenv` argv pairs, so `spec_for` now enforces an explicit key allowlist (`ALLOWED_ENV_KEYS`: the three test-helper keys with non-sensitive-by-construction values; production adapters declare no env keys). Non-allowlisted keys are refused before any process exists, with the key named and the value never echoed (regression tests in `subprocess.rs`). What this does **not** guarantee: value-level sensitivity classification is impossible for arbitrary strings — the allowlist is a key contract reviewed per addition, and a future credential need requires a new stdin/fd transport design under its own decision, never env revival. **Status: MITIGATED — residual generic-env surface is allowlist-bounded; R-1's credential-sentinel condition remains formally outstanding while Decision 5 prohibits the capabilities that would produce it (recorded tension, OD-033). Severity re-rated from P0 to P3-equivalent residual on the basis that no reachable production path carries secrets in argv today; the row remains OPEN in this register until the owner records closure.** No credential values appear in this entry; the historical Groq incident/rotation is owner-reported context, not repository-verified here. |
| **V-67 disposition (2026-12-11, Phase 1C, OD-034/OD-035)** | **Final owner-approved disposition; the original row and 2026-12-10 addendum above are preserved unchanged.** The original P0 exposure (write-text payload in argv, cross-uid readable via `/proc/<pid>/cmdline` on `hidepid=0`, demonstrated 2026-10-10) is **eliminated**: S-17 framed stdin carries the payload (never argv, incl. joiner shell), evidenced by `s17_transport`/governed suites and hosted execution (D.28I). The dedicated credential env transport was **deleted** (D.32). Generic env insertion is now allowlist-bounded at `spec_for` (three test-only keys; production adapters declare none). R-1 condition 1b (credential sentinel) is recorded **not applicable to v0.5.0 while ADR-0054 Decision 5 prohibits credential-bearing Tier-1 capabilities** (OD-034) — a scope disposition creating no safety claim for any credential channel; ADR-0055's eleven evidence items remain the precondition for ever considering one. Decision 7's refusal for `filesystem/write-text` is lifted under OD-035 on Phase 1C qualification (release-mode governed write executed and independently verified locally and from the installed archive; existing suites pass unmodified). Non-atomic truncate-then-write is an accepted Early Access limitation (interruption may leave a partial file; verification prevents false success; no atomicity/durability claimed). **Status: CLOSED WITH OWNER-ACCEPTED P3 RESIDUAL** (residual = allowlisted-key trust assumption + same-UID threat-model exclusion, both documented). The historical Groq credential incident/rotation remains owner-reported context, not repository-verified here. |
| **V-68** | ****`orxnud-task`'s `n_workers_sharing_a_file_produce_exactly_one_winner_per_task` fails intermittently under full-workspace parallel load -- now 12 recorded occurrences; the cause is diagnosed and corrected in A-040**** | Observed once in `./scripts/ci-gates.sh` while 1004 tests ran concurrently; passed 13/13 in isolation and in 8 consecutive `cargo nextest run -p orxnud-task` runs. **The slice that first observed this changed no file in `orxnud-task` or `orxnud-store`; the later occurrences were observed in slices that do touch `orxnud-store`, but only `crates/orxnud-store/tests/s30_restore_not_public.rs`, a different file in a different crate from the failing test. `orxnud-task` is untouched by all of them.** | **milestone:** before relying on a full-workspace green run as evidence -- re-read 2026-10-05| 2026-10-24 | **Low, pre-existing, and not this slice's to fix.** Recorded rather than dismissed because a suite that is intermittently red cannot distinguish a real regression from load, which is exactly the value it is being relied on for. It is a concurrency test over a shared file, so the likely cause is timing under CPU contention rather than a logic error — but "likely" is a guess, and the honest next step is to reproduce it under deliberate contention and read what the failure actually says. Left alone here: this slice changed nothing in `orxnud-task`, and a drive-by fix to a task-engine concurrency test would be a worse change than the flake. Corrected 2026-10-05, because the entry understated its own subject. It said "observed once" with a 13/13 isolation pass rate; the commit that introduced multi-step composition recorded the same test failing **twice more** in full runs while passing **8/8** in isolation, and V-42 records a fourth. So: 4 occurrences across V-42 and V-68, and the isolation pass count fell from 13/13 to 8/8. The cause is still not known -- it is a concurrency test over a shared file, so timing under CPU contention is a *guess*, and this register does not record guesses as findings. What is now measured and stable: the full-workspace suite is green, and has been on every run since, including 1360/1360 locally and 1244/1244 on a hosted runner under the G9 scope ADR-0046 defines. A suite that is intermittently red cannot distinguish a regression from load, so this stays open until someone reproduces it under deliberate contention and reads what it says. **A fifth occurrence was observed on 2026-10-24**, in the first full gate run after the PLAT-007 probe regression test was added: the 1997-test run failed with "every task must be claimed exactly once" (`left: 10`, `right: 12`), then passed 5/5 in isolation, and the next full gate was 1997/1997 green. The cause remains undiagnosed, and this row stays open.

**A sixth occurrence was observed on 2026-11-14**, during the S-30 cache-key work: one `cargo nextest run --workspace --all-targets --no-fail-fast` of 2043 tests failed on this test, while the same run passed 3/3 in isolation, 3/3 in three subsequent full-suite runs with the same change, and 2/2 in two full-suite runs at the parent commit. The slice changed one file, `crates/orxnud-store/tests/s30_restore_not_public.rs` -- so unlike the earlier occurrences, which changed no file in `orxnud-task` or `orxnud-store`, this one DID touch a file in `orxnud-store`, though it is a test file in a different crate from the failing one and it added no subprocess work to the suite (the probe's `cargo vendor` and `cargo check` were already present before it). That difference is stated rather than glossed: it is the only respect in which this occurrence is not obviously identical to the previous five, and it is not enough to attribute the failure, so the cause remains undiagnosed and this row stays open. |

**A seventh occurrence was observed on 2026-11-14**, during the PR-3 correction work: one
`cargo nextest run --workspace --all-targets --no-fail-fast` of 2045 tests failed on this
test, while the same run passed 5/5 in isolation and the suite was green in seven further
runs that day (four standalone and three through the gate script). A **second** full-suite
failure was observed the same day, in a gate run whose failing test name was **not captured**
-- the output had been filtered to the summary line. It is recorded here rather than
attributed, because attributing it to this test on the strength of "G9 failed" alone would be
a guess recorded as a finding, and that is the mistake A-005 exists to prevent. The
uncaptured failure is a separate, unattributed observation.

**It is not this work's load.** The S-30 probe test is the longest-running test in the
suite, and a concurrency-sensitive test elsewhere can fail while it holds the CPU. That
observation prompted a measurement rather than an assumption, because the corrections under
review DO add two cargo invocations to that test. They cost **0.07 s** (the lockfile-removed
check, which fails at resolution) and **0.03 s** (the vendor-hidden check, which also fails
at resolution), against the **10.72 s** of the original probe check that they accompany.
The corrections therefore add **0.1 s to a 12.4 s test -- 0.8%** -- and cannot plausibly
account for the rate. The long pole predates this review cycle, and the flake's rate is
recorded here as observed, with the cause still undiagnosed.

**An eighth occurrence was observed on 2026-11-14**, during the same PR-3 correction work:
another `cargo nextest run --workspace --all-targets --no-fail-fast` of 2045 tests failed on
this test, while the test passed 5/5 in isolation immediately afterwards, the next full-suite
run was green, and the gate run that followed it was green. It is the same intermittent
failure, not a regression: the change under test touches `crates/orxnud-store`, not
`orxnud-task`, and the failing test is in `orxnud-task`.

**A ninth occurrence was observed on 2026-11-14**, also during the PR-3 correction work: a
further `cargo nextest run --workspace --all-targets --no-fail-fast` of 2045 tests failed on
this test, while the gate run that followed it was green and the full suite was green on the
next run. The cause is still undiagnosed, and two occurrences in four full-suite runs is a
rate worth noting rather than a result to explain away.

**A tenth occurrence was observed on 2026-11-15**, in the full gate suite over the S-30 correction tree: `CI=true ./scripts/ci-gates.sh` failed gate G9 with the same test reporting "every task must be claimed exactly once" (`left: 10`, `right: 12`), and G9 passed when it was run on its own. The tree carried the S-30 corrections, which change no file in `orxnud-task`; the only test file they touch is `crates/orxnud-store/tests/s30_restore_not_public.rs`. The cause is still undiagnosed, and this row stays open.

**An eleventh occurrence was observed on 2026-11-16**, in the full gate suite over the
**layer-2** correction tree: the same test failed with "every task must be claimed exactly
once" (`left: 8`, `right: 12`), and the test passed in isolation immediately afterwards
(`1 run, 1 passed`). The tree carried the advisory and async-executor corrections and **not**
the S-30 corrections, so this occurrence was observed on a tree that does not contain the S-30
probe at all -- which is a difference from the ninth and tenth occurrences, and is recorded
rather than smoothed over. The cause remains undiagnosed, and this row stays open.

**A twelfth occurrence was observed on 2026-11-16**, in a second full gate suite over the
same **layer-2** correction tree, with the same failure ("every task must be claimed exactly
once", `left: 10`, `right: 12`). Two occurrences in two runs of the same tree, with the test
passing in isolation each time, is the rate rather than a coincidence to be explained away --
and it is the strongest evidence yet that the trigger is **load**, not the content of the
tree: the tree carries no S-30 probe, and no file in `orxnud-task` is changed by any of the
three layers. The cause remains undiagnosed, and this row stays open.

**A thirteenth observation, and then the diagnosis.** While verifying the final merge, the
same test failed again under deliberate load, and this time it was instrumented rather than
recorded. It is counted here as an observation of the same flake and is the one that produced
the diagnosis: **the fixture claimed twelve tasks against the engine's concurrency budget of
eight.** The task never disappeared; the workers ran out of attempts on `ConcurrencyConflict`
refusals while the tasks sat `pending`. Every detail, and the two defects this separates, is in
**A-040**.

The count of **this** row's occurrences is now **thirteen confirmed** as of 2026-11-16, and the
cause is **diagnosed** in A-040: the fixture's budget did not cover the tasks it claimed, and
the budget check is not atomic with the claim, so the fixture's assertion was only ever
satisfiable by a race. The unattributed failure recorded above is NOT among them. The rate, not
the exact integer, is what the row was about: the flake continues to occur under full-workspace
parallel load, and the count is the number observed up to this date.

| **V-69** | **An approval carries no approver identity anywhere, so it is a bearer token that proves parameters but not consent** | `ApprovalRecord` (`crates/orxnud-domain/src/approval.rs`) has fields `actor_label`, capability, target, params, issued/expires, risk, digest — no approver. `canonical_bytes` (`crates/orxnud-policy/src/digest.rs`) binds `actor.label()`, `actor.authority_root()`, capability, target, params and the time bounds: the *proposer's* identity is inside the digest, the approver's is not. `actor_label` is written to the record and to `task_approvals.actor_label` and is **never read at dispatch** (`grep` finds no comparison outside tests). `Decision::Gate.approver` is *derived* at `engine.rs:396` from the proposer's `authority_root()` — an inference where evidence belongs | **milestone:** before any actor other than `Human` reaches the dispatcher, and **release:** on any change to `canonical_bytes`, `ApprovalRecord`, or the `can_grant` enforcement at `engine.rs:266` | 2026-10-03 | **High, latent, and it becomes live the moment a delegated actor exists.** Not exploitable today: with one local user behind a 0700 socket, minting an approval on request is equivalent to that user consenting. The reason it is High anyway is the *shape* of the failure. `capability/approve` answers any caller, and the runtime hardcodes the approver to the local human, so a pipeline built on this would let an AI-side workflow obtain its own approval through the same endpoint and every stage would report success — a **false demonstration of governance**, which is worse than no delegation because it would be trusted. The load-bearing consequence is that `can_grant()` is currently enforced in exactly one non-test place and only refuses an actor with neither grant capability nor an authority root; it cannot check *who approved* because there is nothing to check. **Now implemented.** ADR-0037 (D1, D2) landed: the record carries an explicit `approver`, `canonical_bytes` binds both parties under a `v2` prefix, `authorise` refuses a non-granting approver and an approver who is not the proposer's authority root, and `issue_approval` refuses to mint without `can_grant()`. Verified by mutation: removing the approver from the digest fails `the_digest_binds_the_approver_so_one_consent_cannot_be_replayed_by_another`. Demonstrated end-to-end on the governed task path, where a proposal delegated by the local human is approved with `actor_label: ai`, `approver: human`, `authority_root: local`. |
| **V-70** | **An `Actor` arriving over local IPC is an asserted principal, not an authenticated identity, and the type does not say so** | `Actor` derives `Serialize, Deserialize` (`crates/orxnud-domain/src/actor.rs`), so `Actor { user: "H" }` can be sent by any caller. `crates/orxnud-daemon/src/runtime.rs:560` hardcodes `local_actor()` and never reads an actor from the request, so nothing depends on this yet | **release:** any move to multi-user access, any transport beyond the local socket, or any code that starts treating a deserialised `Actor` as proof of identity | 2026-10-03 | **Medium, and it is a hazard rather than a defect.** Nothing is wrong today: the practical boundary is the 0700 Unix socket plus the single-user local model, and the runtime not accepting an actor at all is the strongest possible current posture. The risk is entirely in what comes next — `Actor` being `Deserialize` is easy to later read as "the daemon knows who this is", which is the same class of mistake ADR-0034 caught in `CapabilityInvocation`. Three things must stay distinct in naming, docs and tests: *principal assertion* ≠ *principal authentication* ≠ *principal authorization*. Recorded so that multi-user work starts by naming the boundary rather than inheriting an ambiguity. Settled as a constraint by ADR-0037 (D6); deliberately **not** fixed, because multi-user authentication is out of scope and inventing a half-measure now would be worse than the honest gap. |
| **V-71** | **Task lease and worker identity must never grant or derive capability authority — currently true only by absence of code** | A lease grants exactly one capability: completion fencing (`complete` requires a live lease from that worker), plus `extend`/heartbeat and the concurrency slot. Verified: **no `Actor::` is constructed from a task or a lease anywhere in `orxnud-task`, `orxnud-daemon` or `orxnud-store`** — the only non-test construction is the hardcoded local human at `runtime.rs:560` | **milestone:** before `task → capability` execution is wired, and **release:** on any change that derives an actor, a grant or an approval from a task id, a lease or a worker identity | 2026-10-03 | **Low now, and the most important thing in this block to preserve.** It is currently guaranteed by nothing but the absence of the code path that would break it, which is exactly the kind of truth that erodes without anyone deciding to erode it. The foreseeable regression is convenient rather than malicious: wiring task-driven execution makes it natural to derive the actor from the claimed task, and that derivation would silently convert *ownership of a workflow* into *authority to perform every capability the workflow represents*. **Now implemented and demonstrated.** The proposal path builds the proposer from the task identity and never from the lease holder, and the `task_proposals` table has no worker column at all, so the escalation is unavailable by schema as well as by code. ADR-0038 (D5) is a regression test: `the_lease_holder_does_not_become_the_proposer` asserts that a worker without the live lease cannot propose and that a legitimate holder's proposal records a delegated actor rather than itself. Verified by mutation: deriving the actor from the worker string fails it. Also worth keeping in view while wiring: `may_use_approval` checks expiry only and never verifies the digest against the action, deferring that to policy — so it must not be read as "this action is authorised". |
| **V-72** | **Durable proposal parameters were parsed with `.unwrap_or(json!({}))`, so unreadable stored state produced a *verified* execution of `{}`** | `execute_proposal` in `crates/orxnud-daemon/src/runtime.rs` built the `ActionRequest` from `serde_json::from_str(&proposal.params).unwrap_or(json!({}))`, while the digest is computed over the stored canonical **text**. A corrupt row therefore still matched its own digest and the adapter then ran with empty parameters | **milestone:** closed in this slice, before any second delegated capability | 2026-10-03 | **High, and fixed.** The shape is the reason it matters: this was not a crash and not an error, it was a *successful governed execution of parameters nobody approved*, reported as `verified: true`. Defaulting is only safe when the default is also what was authorised, and here it never is. It is worth recording as a class rather than an instance: any durable field that feeds a digest must be parsed with a hard failure, because the digest covers the text and therefore cannot detect that the structured reading of that text failed. `unreadable_stored_parameters_are_refused_rather_than_defaulted` corrupts both the proposal and the approval row so the action-mismatch pre-check cannot mask the parse guard, and asserts `proposal-corrupt` with no side effect. |
| **V-73** | **A consistently wrong canonicalisation is invisible to every behavioural test** | Discovered by mutation: replacing the proposal's canonical form with `{}` left all 26 governed tests green, because the proposal stores what it is given, approval is computed over the stored value, and execution replays the stored value — so a uniform substitution is self-consistent | **milestone:** before any capability whose parameters carry authority, and **release:** on any change to `canonical_params` or to how a proposal's params are stored | 2026-10-03 | **Medium, mitigated.** Not a defect in the implementation — a gap in what behavioural tests can see. Every end-to-end assertion in the governed suite asks "did the right thing happen", and a uniformly-wrong canonicalisation still does the right thing *for the wrong recorded operation*. The only test that catches it compares the stored canonical text against the request that produced it (`the_proposal_commits_to_the_parameters_that_were_requested`), which was added after this was found by mutation rather than by reading. Recorded because the general lesson is easy to forget: mutation testing finds holes that green suites do not, and this one was invisible until a mutation was aimed at it. |
| **V-74** | **`orxnud-task`'s wall-clock regression bounds fail under CPU contention, and they are the only tests in the workspace that can** | Observed twice in isolated `git archive` builds of this milestone: `completion_latency_is_the_other_half_of_the_hot_path` and `recovery_scales_with_the_backlog_and_stays_bounded` failed while a cold workspace build was still finishing. Both pass 3/3 in the warm checkout, and both call `report(...)`, which asserts a per-operation microsecond bound rather than a correctness property | **milestone:** before treating an isolated-build verification run as evidence, and **release:** if the task engine's write path changes | 2026-10-05 | **Low, and deliberately not "fixed".** The failure is the tests doing their stated job — the file's own comment says the purpose is to notice a 10x regression, and a cold build competing for CPU is not a 10x regression in the engine. Raising the bounds would destroy the only signal these tests provide. The honest consequence is procedural: **an isolated-build run of the full suite is not a valid verification signal while a build is in flight**, and the isolated run must be repeated on a quiet machine before it is believed. Distinct from V-68, which is a correctness test flaking under parallel test load; this is a performance bound flaking under *build* load, and the two should not be conflated when triaging. Re-read 2026-10-05; **not triggered** by this work, and the reason is worth keeping. Every verification run behind V-85/86/87 was against a warm `target/`, which is exactly the condition under which this entry says the signal is valid -- an isolated cold build while a build is still in flight is what invalidates it. `completion_latency_is_the_other_half_of_the_hot_path` and `recovery_scales_with_the_backlog_and_stays_bounded` both pass on the warm checkout, in the full-workspace run and as gate G9. |
| **V-75** | ****CLOSED, on live-run evidence: a real language model has produced and executed a governed action proposal inside OpenRayNux. This is a recorded operator run, NOT reproducible CI evidence**** | Groq `https://api.groq.com/openai/v1`, model `openai/gpt-oss-120b`, real credential resolved from the platform Secret Service, real TLS handshake. The model emitted `{"contents":"OpenRayNux real model verification","path":"final.txt"}` for capability `filesystem/write-text`; the deterministic parser and `ParamSchema` accepted it unchanged; proposal `p-v75-1791123558254` reached `waiting-for-user` with an empty workspace; unapproved execution was refused `approval-required`; a human approval recorded `approver=human, proposer=ai, authority_root=local`; the governed path re-ran policy, took a fresh lease, executed in the Tier-1 sandbox and returned `verified: true`; `final.txt` matched the requested bytes exactly (sha256 `47499ca1…`); the task reached `completed`; `spent_approvals` held one row | **milestone:** closed on a live run; **release:** re-run if the provider adapter, the proposal parser, or the approval path changes materially -- the recorded run is not re-executed by any gate| 2026-10-05 | **Closed on evidence, in three stages, and the failures were as informative as the success.** Stage one: the model chose the right capability and parameters but omitted `target`, and was refused `proposal-target-missing` three times with **zero** durable proposals, approvals or audit rows. The cause was ours — the menu announced `id`, `purpose` and `parameters` and never mentioned that a capability might *require* a target, so compliance was impossible. Fixed by deriving a `target:` line from `TargetSemantics` (V-80). Stage two: a successful run wrote `provenance.model = "openraynux/task-agent"` into the signed audit journal while the provider that answered was `openai/gpt-oss-120b` — the reply was always right and the *journal* was wrong, which is the worse direction for an audit. `delegated_actor` now takes the model identity as a parameter sourced from `provider.model_id()`, the provider instance that actually ran `complete()`; the direct `task/propose` path, where no model participates, records `none/direct-proposal` rather than a model name; and `prompt_hash` remains an explicit placeholder because this code does not version its prompt framing (V-81). Both fixes are regression-tested from the **durable row**, not the reply, and each was verified to fail when the provenance is reverted. What this does **not** claim: that the model reasoned well. The task was one sentence with one obvious answer, and a 120B model got it right after being told the field existed. It demonstrates the *contract* works end to end with a real model, not that OpenRayNux can do useful work. Re-read 2026-10-05 to fix a category error this entry invited. It is closed, and the closure is real: a real Groq `openai/gpt-oss-120b` produced a proposal, a human approval recorded `approver=human, proposer=ai`, the governed path executed it in the Tier-1 sandbox, and the file matched byte for byte. But nothing in CI performs that run, and no gate can, because it needs a live credential and a third-party endpoint. **What CI does cover is everything around the model call**, and that is now substantial: `tests/http_provider.rs` and `tests/https_provider.rs` drive the real adapter against a real `rustls` server (11 handshake tests), `tests/credential_hygiene.rs` runs a sentinel through every path that touches the credential, `proposer.rs` carries 29 `prior_step` tests, and `cli_e2e` drives propose-approve-execute end to end through the shipped binaries. The distinction to keep: **the model's contribution is live-run evidence; the path around it is CI evidence.** Neither substitutes for the other. |
| **V-76** | **A capability now refuses an unrecognised parameter instead of ignoring it, and the proposer enforces the declared shape before a proposal is durable** | `write_text::parse` and `text::text_param` reject a field they do not read (`crates/orxnud-capability/src/{write_text,text}.rs`); `ParamSchema::validate` is the same rule stated once in the domain layer and asserted to agree with both parsers (`crates/orxnud-capability/src/schema.rs`); `proposer::validate` applies it at propose time (`proposal-schema-mismatch`, `proposal-target-missing`). Found by the schema/capability agreement test the moment it was written | **milestone:** before a model is trusted to emit parameters for a capability whose parser it cannot see, and **release:** while any capability accepts unknown fields | 2026-10-04 | **Real behaviour change, not a refactor.** Previously a caller could send `{"text":"hello","data_class":"regulated"}` to `text/word-count` and receive `words: 1, verified: true` — safe, because the forged field was inert, but it reported success for a request the capability had not actually understood. Ignoring an unknown field is how "I asked for regulated handling and got default handling" happens without anything looking wrong. Two independent tests had encoded the permissive behaviour as correct (`cli_e2e::a_client_cannot_forge_authority_through_parameters` asserted a verified count for forged input). Refusal is now the stronger position and both layers hold it: the schema catches it at propose time, and the parser still catches it at execution for a proposal that reached execution another way. The refusal names the offending field, because an operator cannot otherwise tell a capability bug from a malformed request. Reported as `verified: false, undetermined: true` rather than a refuted outcome, which is correct: nothing ran, so nothing was disproved. |
| **V-77** | **CLOSED — the provider adapter speaks TLS, with certificate chain and hostname verification, and cannot be downgraded to plaintext** | `transport::TlsConfig::connect` (`crates/orxnud-daemon/src/transport.rs`) uses `tokio-rustls` against `rustls-native-certs`, so the host trust store is read at run time; `Scheme::carries_credentials` is true only for TLS, so an `Authorization` header cannot be attached to a plaintext connection even when plaintext is explicitly permitted; redirects are not followed, so a far side cannot deliver a downgrade either. `crates/orxnud-daemon/tests/https_provider.rs` drives a real `rustls` server on a loopback port with a certificate generated per test by `rcgen` | **release:** blocking — a credential must not cross an unencrypted connection | 2026-10-04 | **Closed with tests rather than with a claim.** Eleven tests run a genuine handshake: a trusted certificate succeeds, an untrusted issuer is refused, a certificate for the wrong address is refused by name, a plaintext server on an `https://` URL is a handshake failure, a handshake that never completes times out, a refused connection is `provider-unreachable` rather than a bad response, `https` never becomes plaintext, a plaintext endpoint is refused with a reason naming `https`, permitted plaintext still carries no credential, a redirect is not followed, and a TLS failure message never contains the credential. The tests pin a generated CA rather than trusting a public root, so an *untrusted* certificate is genuinely refused instead of merely absent from a list. Mutation-tested: making the TLS branch answer over plaintext fails three of them. Licences were checked before the dependency was added — `ISC` and `BSD-3-Clause` joined the `deny.toml` allowlist for `rustls-webpki`, `untrusted`, `ring` and `subtle`, and `webpki-roots` was rejected as MPL-2.0. |
| **V-78** | **CLOSED, after V-79 — `orxnuctl provider credential set` stores the provider API key through the platform secret store. The first closure of this entry was premature: the command could not store anything on any host, because the store it used never probed (V-79)** | `crates/orxnuctl/src/provider.rs` reads the value from stdin via `read_from_stdin` and writes it with `SecretsContract::set` against `SecretRef(provider-api-key, local)` — the same reference `http_provider` resolves; the argument parser refuses every spelling that would carry a value (`no_spelling_of_the_command_accepts_a_credential_as_an_argument`); `credential_state()` classifies nothing-stored, blank and store-unavailable as three distinct states rather than one | **release:** blocking — the feature was complete and unreachable | 2026-10-04 | **Closed, and the storage path is the whole point of the slice.** The value is read from stdin because an argument is visible in `ps` output and shell history; nothing echoes it back, not even a prefix, because a prefix is four characters of a credential in every terminal scrollback and CI log. An empty value is refused rather than stored: an empty credential that *exists* produces `Bearer ` and a failure that looks like a rejected key rather than a missing one. `crates/orxnud-daemon/tests/credential_hygiene.rs` runs one sentinel value through every path that touches it and asserts its exact bytes appear in none of them — provider refusals, `Debug` on the provider, `Debug` on the store, `status` output in all three states, and every file under a real daemon's state root after a full store-and-serve cycle. A store whose failure quotes the credential is redacted at the CLI boundary while an ordinary store error is still reported, because redaction must not swallow the diagnosis. Gate G2(b) was amended to permit `orxnud-domain` and `orxnud-platform-secrets` for the CLI, on the reasoning that this command must use the authoritative `SecretRef` rather than invent one that would write a credential the provider cannot read. **Two defects found by real-host verification and since fixed:** `KeyringSecrets` had a derived `Default` that skipped detection entirely, so `set`/`status`/`delete` reported "no secret store is available on this host" on a host whose Secret Service was working (V-79); and `probe()` required `delete_credential()` to succeed although its own comment said cleanup failure was ignored, so a store that could be written to but not cleaned up was reported absent. Detection now returns `Probe::{Available, Unavailable, AvailableWithStaleProbeEntry}` -- availability comes from the write alone, and a leftover probe entry is reported as its own outcome and surfaced at startup rather than being swallowed or mistaken for a missing store. Verified on the real host: `status` reported nothing stored, `set` reported `stored`, `status` reported `present`, `delete` reported `removed`, and passing `--api-key` was still refused. |
| **V-79** | **`KeyringSecrets` derived a `Default` that manufactured an unavailable store, so the credential path was inoperable on every host while the whole test suite passed** | `KeyringSecrets` had `#[derive(Default)]` over `available: bool`, so `default()` produced `available: false` without probing; all three production call sites used `default()` (`orxnud-daemon/src/main.rs` twice, `orxnuctl/src/main.rs`). Found only by running `orxnuctl provider credential status` on the real host during V-78 verification, after `secret-tool` had already proved the Secret Service was reachable | **release:** blocking — the feature was unusable everywhere, not merely on some hosts | 2026-10-04 | **The hermetic suite could not have caught this, which is the finding.** Every test in the tree constructs a store with `assume_available()`, which skips detection, so detection had **no test at all**; a suite that never exercises the code under repair cannot report it broken. The real-host check was the only thing that found it: `KeyringSecrets::new()` probed and reported the store present, while `default()` reported `NoStore` on the same machine, same keyring, same second. Fixed by removing the `Default` entirely rather than redefining it, because every possible meaning of it is a footgun -- "probe" makes a side-effecting constructor out of `default` and would drag the real keyring into tests, and "assume unavailable" is the bug itself. `new()` and `assume_available()` now have to be chosen by name, and `clippy::new_without_default` is refused on purpose with that reasoning recorded. The related cleanup defect -- `probe()` requiring `delete_credential()` to succeed while its own comment said cleanup was ignored, which reported a working store as absent -- is fixed alongside it and recorded under V-78. |
| **V-80** | **The AI capability menu never announced a capability's target requirement, so a real model was asked for a field it had never been told about** | `user_message` emitted `id`, `purpose` and `parameters` per capability and nothing about `TargetSemantics`, while the validator enforced it (`crates/orxnud-daemon/src/http_provider.rs`). Found by the first live run: `openai/gpt-oss-120b` omitted `target` on three consecutive attempts and was refused each time | **milestone:** closed with the menu fix | 2026-10-04 | **An information gap, not model misbehaviour, and not a reason to loosen the parser.** `AllowedCapability` has always carried `target: TargetSemantics`; the *validator* read it and the *menu* did not. Asking for a field we never described, then refusing the model for omitting it, is a defect on our side dressed up as a correct refusal. The fix adds a `target:` line derived from the declaration so a capability cannot be announced as needing a target when it does not, asserted for all three variants plus one-line-per-entry attribution. Nothing in the parser, `ParamSchema`, approval flow or capability semantics changed. |
| **V-81** | **Audit provenance named a hardcoded model that never answered** | `delegated_actor` passed the literal `"openraynux/task-agent"` into `ModelProvenance`, so every AI actor in the signed journal claimed that model regardless of which provider replied | **release:** blocking for any claim of truthful audit | 2026-10-04 | **The reply was always right; the journal was wrong.** The API response said `model: openai/gpt-oss-120b` on the very first successful run while `task_proposals.proposer` and both `audit_log` records said `openraynux/task-agent`. An audit that misattributes the model is worse than no audit, because it looks like evidence. The model identity is now a parameter to `delegated_actor`, supplied by the provider instance that actually executed `complete()` via `model_id()` — read from the answering object rather than from configuration, so it cannot name a model that did not answer. The direct `task/propose` path, where no model participates at all, records `none/direct-proposal` rather than borrowing a model name. `revision` and `prompt_hash` are unchanged: `prompt_hash` remains the literal `"phase-2"`, which describes a prompt-framing version this code does not version — recorded as a known placeholder rather than quietly left to look meaningful. Two tests read the **durable** row rather than the reply, and both were confirmed to fail when the provenance is reverted to the hardcoded value. |
| **V-82** | **An expired approval authorises nothing and never dead-ends a proposal: it is refused before any write, refused again before the execution lease is taken, and a proposal whose approval lapsed unconsumed can be approved again with a fresh digest** | `TaskRepository::record_approval_replacing_expired` (Recorded / ReplacedExpired / Refused, one IMMEDIATE transaction, conditional `UPDATE` re-asserting both preconditions); `capability/approve` checks `is_valid_at(now)` before writing and re-checks the stored row; `task/execute` checks `is_valid_at(now)` before `begin_approved_execution`, using the same `now` the policy stage then receives. Evidence: `tests/expiry.rs` (12), `task_repo.rs::replace_expired` (7), and the rewritten `an_expired_approval_is_refused_and_writes_nothing` | **closed, implemented** — ADR-0049. Superseded the previous `tracked, not fixed`. The **scoped session grant** half of Q-OPEN-14 is explicitly *not* closed by this. | **release:** any change to `ApprovalRecord::is_valid_at`, `record_approval_replacing_expired`, the `capability/approve` guards, or the `task/execute` ordering | 2026-10-06 | **CLOSED, after being reproduced against the real store before any edit. What was proven,
and how.** Reproduced first: `approve(ttl_ms: 0)` returned success with `expires_at ==
issued_at` and set the proposal to `approved`; a second approve was refused with
`proposal-already-decided`; `task/execute` was refused with `approval-expired`; the task was left
`running` under a fresh 30-second lease; and cancellation was the only recovery. **Two further
facts the original entry did not record, both found while reproducing it:** an approval that
expired *while the task waited* -- the ordinary case, since a human wait is unbounded and a TTL
is not -- produced the same dead end and was the **more** common route; and `task/execute` took
the lease *before* the policy stage refused, so every expired attempt parked the task as well as
dead-ending it. Both are fixed. **The security half was never wrong**, and its existing test is
kept and strengthened: an expired approval writes nothing. **What the fix changes:** an approval
already expired on arrival is refused before any write, so an operator's mistyped TTL cannot
produce this at all; an expired unconsumed approval is replaced by a **fresh digest** rather
than extended, so no surviving authority is left to present; a live or consumed approval may not
be replaced, which is what keeps single-use intact; and the expiry refusal now happens before the
execution lease is taken. **Boundary, pinned:** `is_valid_at` is `now < expires_at`, so an
approval is expired *at* its expiry instant, and the store's replacement check uses the same
operator. **Mutation-checked**, with two exceptions recorded in ADR-0049 rather than omitted: two
redundant preconditions could be deleted without a test failing, because an earlier guard inside
the same transaction decides those cases; the authoritative guard for each was separately
confirmed to be caught. **Concurrency:** two callers replacing one expired approval produce one
replacement and one refusal, deterministically. **Restart:** a crash after expiry neither
resurrects the expired approval nor blocks recovery, both tested through the real store.
**Step and task isolation:** a replacement binds the proposal's durable `step_no`, and an expired
approval can neither cross a step boundary nor retain a read observation — both tested. **The fourth thing it recorded is now fixed by ADR-0050 / V-89:** the `INTERNAL_ERROR` an
ordinary state refusal returned was cross-cutting rather than expiry-specific, so it was left out
of this defect's scope and closed separately; `TaskFault::Engine` no longer exists as a
classified `INTERNAL_ERROR` sink. |

| **V-83** | **One approval authorised the same action at every step of a multi-step task** | Under digest `v2` the canonical tuple was (approver label, approver root, proposer label, proposer root, capability, target, canonical params, issued, expiry) with no logical step, so a task whose step 2 repeated step 1's exact action found step 1's approval still matching. `authorise` recomputed the digest with no step, and the single-use `consumed_approvals` ledger is keyed by that digest, so one consent silently covered N identical steps. | **fixed** | 2026-10-04 | The digest prefix is now `v3` and `step_no` is the final canonical field; `ApprovalRecord` carries `step_no`, and `authorise` verifies against the step recorded on the approval rather than a caller-supplied one. Tests written first: `the_v3_tuple_is_the_v2_tuple_with_a_version_and_a_trailing_step`, `two_identical_actions_at_different_steps_have_different_digests`, `every_pre_existing_field_still_changes_the_digest`, `v3_and_v2_differ_for_the_same_action`, `a_v2_digest_does_not_verify_under_v3`, `the_step_on_the_record_is_the_step_that_is_verified`. Mutation-checked: dropping `step_no` from the tuple, reverting the prefix to `v2`, and hardcoding the recomputed step to `1` each fail at least one test. Historical `v2` approvals fail closed and remain structurally verifiable in the audit chain; no compatibility shim was added. The durable proposal is the only authority on the step — no CLI field supplies it, and it is never inferred from `attempt_no`. Composing the counter itself is later Stage 3 work and is not done here. |

| **V-84** | ****A task at a step boundary is advanced only by an explicit `claim_next_step()`, and only `task/continue` calls it: the generic claim still never advances a boundary**** | `claim()` and `take_lease()` select `WHERE state = 'pending'`, and `idx_tasks_claimable` is `WHERE state = 'pending'`. A task in `AwaitingNextStep` is therefore invisible to a polling worker and is advanced only by the targeted `claim_next_step()` added in Stage 3d. This is a deliberate separation, not an oversight: continuation is a distinct operation from first dispatch. **Satisfied 2026-10-06 (ADR-0047):** `task/continue` is the production caller, and `the_generic_claim_does_not_take_a_step_boundary` still pins that the generic claim path stays `Pending`-only and the index was not widened. | **met** | 2026-10-06 | **Orchestration requirement, recorded so it is not rediscovered as a bug:** a production execution loop **must explicitly resume `AwaitingNextStep` via `claim_next_step()` and must never depend on `claim()` polling to discover a boundary.** The intended shape is `execute step -> verified -> AwaitingNextStep -> continuation notices boundary -> claim_next_step() -> propose next step`, and after human approval `approval -> claim_next_step() -> fresh lease -> Running -> execution`. Widening the generic claim was considered and declined: it would assert that *any* polling worker seeing a boundary is entitled to advance it, which is a new scheduling contract broader than the composition work designed so far, and it would additionally require deciding `Pending`/`AwaitingNextStep` coexistence and ordering semantics, changing `idx_tasks_claimable`, and confirming every existing worker implementation understands the new state. The claim index was not widened. (Migration **10** was later added for an unrelated key defect: `task_approvals` was keyed `(task_id, attempt_no)` while `attempt_no` restarts per step, so a second step's approval collided with the first's and was silently discarded by an `INSERT OR IGNORE`. That key is now `(task_id, step_no, attempt_no)`, matching `task_attempts`.) The behaviour is pinned by `the_generic_claim_does_not_take_a_step_boundary`, so a future change to the claim query has to notice and revisit this decision deliberately. Until a continuation loop exists above the repository primitive, multi-step tasks stop at the boundary by design. Re-read 2026-10-05 and the second half of the claim is now stated, because it is the half a reader is most likely to assume the other way. `TaskRepository::claim_next_step()` exists and is tested (`task_repo::advancement_tests` plus `the_generic_claim_does_not_take_a_step_boundary`, which pins that the generic claim path stays `Pending`-only and `idx_tasks_claimable` was not widened). **There was no production caller** when this entry was first written: `grep -rn claim_next_step crates --include=*.rs | grep -v task_repo.rs` returned nothing and `orxnud-daemon` exposed no IPC method that reached it, so the delivered state was a *governed primitive* -- a state, a targeted claim, step-scoped approvals and attempts, a step-bound digest -- with the orchestration deliberately unwritten. ADR-0043 recorded that as a requirement rather than a bug, and this entry was where a reader was to confirm it was still unmet. **Now met:** `orxnud-task`'s engine and `orxnud-daemon`'s `TaskService` each expose exactly one pass-through to it, `task/continue` calls it once per boundary and never widens the generic claim, and `crates/orxnud-daemon/tests/continuation.rs` asserts the exactly-once behaviour under two concurrent continuations. Reaching the boundary also required making `max_steps` settable at `task/create`; without it the schema default of 1 meant no task could ever reach one, so this gap was not only unwired but unreachable. |
| **V-85** | **A GitHub-hosted Linux runner cannot create the user namespace `bwrap` needs, so `host_backend_name()` reports a backend on a host that can isolate nothing — and the current image does not even ship `bwrap`** | `host_backend_name()` is compile-time; `BwrapRunner::probe()` is runtime. Measured: with `bwrap` present, `AvailableGuarantees { visibility: false, tree_lifetime: false }`, so `check()` refuses and `can_fulfil` is false — which is the `the execution backend cannot establish the required sandbox guarantees` refusal two `orxnuctl::cli_e2e` tests were failing on. Root cause is `kernel.apparmor_restrict_unprivileged_userns` on Ubuntu 24.04+ with no per-binary AppArmor grant for `bwrap`. The full fingerprint is printed by `scripts/preflight.sh` on every `linux-gates` run, and by `.github/workflows/probe-runner-capability.yml` on request | **milestone:** every `linux-gates` run — the step is placed *before* the gates so the reason is in the log on exactly the runs that need explaining | 2026-10-05 | **High, and it was invisible.** Nothing in the tree said the runner could not sandbox: the backend name said `bwrap`, `bwrap --version` succeeded, and the only symptom was a red test whose message named a guarantee without naming the host. Three consequences followed. (1) A host-level `bwrap --version` check would have reported success on a host that can isolate nothing — so presence is not capability, and the probe has to *run* the namespace. (2) CI fail-fasts, so the two visible failures were hiding six more: `--no-fail-fast` on a simulated incapable host found 8 `cli_e2e` tests in total, 14 in `governed_path`, and 25 in the sandbox crate. Any future "only two tests fail" reading of this register should be checked against that. (3) The test's gate was `#[cfg_attr(not(target_os = "linux"), ignore)]`, which asks a platform question rather than a capability one and skips rather than tests, leaving the interesting state untested everywhere. ADR-0046 fixes the surfacing and the assertions; it does not change the contract. **Re-measured 2026-11-08 (probe run `42419194419`, commit `853819b`):** the premise that the runner *ships* `bwrap` no longer holds — the current hosted images (Ubuntu 24.04.5 LTS, image `20261101.360.1`; Ubuntu 22.04.5 LTS) have **no `bwrap` on disk** (`bwrap: absent`), and the probe installed bubblewrap itself (0.9.0 on 24.04, 0.6.1 on 22.04) before measuring. The property this row records is unchanged and is now stated without the stale premise: with `bwrap` present, `kernel.apparmor_restrict_unprivileged_userns` is `1` on the 24.04 image and the host still isolates nothing (`guarantees: visibility=false tree_lifetime=false resources=false`, `tier1_executable: no`); on the 22.04 image the same sysctl is `0` and the same probe establishes the production posture (`visibility=true tree_lifetime=true`, `tier1_executable: yes`, sandbox identity `uid_map 1001 0 1`, `CapEff 0000000000000000`). **Presence is not capability** — the point of this row — but on the current images even presence has to be arranged before the question is worth asking. |
| **V-86** | **`--privileged` and `--cap-add=SYS_ADMIN` make the Tier-1 probe pass without creating a user namespace, so a container green run is not evidence for the production configuration** | `BwrapRunner::probe_identity()`, which now runs the same product argv as `namespace_probe` (corrected 2026-10-24; it previously did not) and reads `/proc/self/uid_map` and `CapEff` from inside the result. Measured: production host and the chosen container both give `uid_map 1000 0 1`, `CapEff 0000000000000000` — a single-entry nested map with no capabilities. `--cap-add=SYS_ADMIN` gives `uid_map 0 0 4294967295`, `CapEff 00000000a82425fb` — the full identity map, i.e. no nested user namespace at all | **release:** any change to `scripts/run-sandbox-tests.sh`'s container flags, and on any `sandbox-integration` run, which calls `preflight --require` first and exits non-zero unless the nested shape is observed | 2026-10-05 | **Critical, and the reason the obvious fix was rejected.** Inside a `CAP_SYS_ADMIN` container `bwrap` runs with the caller's pre-existing privilege over the container's own mount namespace, so it never exercises the unprivileged-userns path every real user depends on — a leak contained there may not be contained in production, and a capability that fails to nest there is never tested. A passing Tier-1 suite in that container would be evidence about a configuration OpenRayNux will never ship, which is worse than no evidence because it looks like evidence. The container actually used grants **nothing**: `--security-opt seccomp=unconfined` (Docker's default seccomp returns EPERM for `unshare(CLONE_NEWUSER)`, measured — with seccomp on even `unshare -U` fails) and `--security-opt systempaths=unconfined` (Docker bind-mounts over `/proc/kcore` and `/proc/sys`, so procfs is not "fully visible" and the kernel refuses a nested procfs mount, measured as `bwrap: Can't mount proc on /proc`). The tests then run under `setpriv` as uid 1000 with `--inh-caps=-all --bounding-set=-all`, which forces `bwrap` to nest. The generalisable rule: **a sandbox test is evidence only if it ran in the same privilege configuration as production, and the way to know that is to read the identity from inside the sandbox, not to infer it from how the sandbox was launched.** **Corrected 2026-10-24 (PLAT-007):** the earlier claim that `probe_identity` ran the *same* argv as `namespace_probe` was false. `namespace_probe` used `--ro-bind / /` and fewer flags; `probe_identity` had its own argv. Both now go through `probe_command` → `build_command(&SandboxSpec)`, so they share the product argv. The identity measurement above is unchanged, but the probe only became a test of the product argv on 2026-10-24. |

| **V-87** | **A container cannot escape `apparmor_restrict_unprivileged_userns` on the pinned GitHub-hosted runner image, so that image yields no positive Tier-1 evidence — but the restriction is a property of the image, not of hosted CI as a whole (re-measured 2026-11-08)** | `scripts/run-sandbox-tests.sh`, measured on `ubuntu-latest` inside the container it configures (`seccomp=unconfined`, `systempaths=unconfined`, uid 1000, every capability dropped). Reported on every run of CI job `sandbox-integration`, before any suite: `uid/gid 1000/1000`, `CapEff 0000000000000000`, `guarantees: visibility=false tree_lifetime=false resources=false`, `tier1_executable: no`, `== sandbox identity unavailable ==`. `--security-opt apparmor=unconfined` was tried and does not help: the restriction is a sysctl, not a profile on `bwrap`. **Re-measured 2026-11-08 (probe run `42419194419`, commit `853819b`), on the host rather than in the container, with the pinned image beside the candidate as the control:** `ubuntu-24.04` (Ubuntu 24.04.5 LTS, kernel `7.0.0-1017-azure`) — `kernel.apparmor_restrict_unprivileged_userns` = `1`, `guarantees: visibility=false tree_lifetime=false resources=false`, `tier1_executable: no`, `preflight --require` exit 1, reproducing this row exactly; `ubuntu-22.04` (Ubuntu 22.04.5 LTS, kernel `6.8.0-1070-azure`) — the same sysctl is `0`, `guarantees: visibility=true tree_lifetime=true resources=false`, `tier1_executable: yes`, sandbox identity `uid_map 1001 0 1` with `CapEff 0000000000000000` — the **nested, unprivileged shape, i.e. the production configuration** — and `preflight --require` exit 0 | **release:** any change to the container flags, to the runner image pin, or to `ubuntu-latest`; re-measure before believing any claim that CI proves the sandbox | 2026-10-05 | **High, and it corrects a conclusion this project would otherwise have drawn wrongly.** The same container **does** reproduce production on a host with no AppArmor loaded -- measured, `uid_map 1000 0 1` and `CapEff 0` inside the sandbox, against the full identity map `0 0 4294967295` a `--cap-add=SYS_ADMIN` container gives. So a local pass was available and would have been a **false assurance**: the difference between the two hosts is the one thing that matters, and only the runner shows it. Recorded consequence: *a sandbox measurement taken on a host whose confinement policy differs from production is not evidence about production*, which is the same shape as V-46's "delegation is per-host" and the reason the preflight prints the identity rather than a boolean. **Deliberately not fixed by weakening the host.** Turning this green needs either `kernel.apparmor_restrict_unprivileged_userns=0` or a per-binary AppArmor profile for `bwrap` loaded on the runner, and both are a host security-policy change made so a test can pass -- the trade `scripts/run-resource-tests.sh` already declines about a desktop session's cgroup delegation. So the lane reports the gap in capitals, produces no positive evidence, and exits successfully; **a green `sandbox-integration` means "the environment was measured", not "the sandbox was proven."** Positive Tier-1 evidence comes from a host that can create an unprivileged user namespace (`run-sandbox-tests.sh --host`), and cgroup enforcement from `run-resource-tests.sh`, which needs delegation and therefore a different container. **Corrected 2026-11-08:** the original wording — *no positive Tier-1 evidence is obtainable in GitHub-hosted CI* — was too strong, and the measurement above is what shows it. The limitation belongs to the **pinned image** (and to the container route, which inherits that image's AppArmor policy), not to hosted CI as a class: on a hosted `ubuntu-22.04` image the **host itself** establishes the production Tier-1 posture, which the sandbox lane could therefore run there — and has not yet been run there. **What is established, and what is not:** the *guarantees* are establishable on that image (visibility and tree lifetime, in the nested unprivileged shape `preflight --require` demands), and `resources` is `false` there because a hosted runner delegates no cgroup controllers, so resource enforcement remains the `resource-enforcement` lane's separate, delegated-container claim. The Tier-1 **suites** have **not** been run on `ubuntu-22.04`: there is no positive Tier-1 evidence yet, only the measurement that it could be obtained there. Moving the lane onto that image is a separate, deliberate decision with its own commit and its reason attached, because the image pin exists so that a recorded finding stays attributable to the image it was taken on. |

| **V-88** | ****Only the verified output of an approved `filesystem/read-text`, released once, across one step boundary, to the `(endpoint, model)` identity that asked for it, can leave this machine for a provider**** | `Observation::step_no` and `ObservationStore::take_for` (eligibility is `step_no + 1 == requesting step_no`, plus task and `ProviderIdentity::matches`); `ProposalProvider::destination` defaults to `None`; `retain_read_observation` requires `output_is_ephemeral && is_verified()` and an `Actor::Ai` naming the configured model; `DisclosureBatch` has a private field; `release_observations` appends a `DisclosureRecord` before the request and refuses on append failure. Evidence: `crates/orxnud-daemon/tests/disclosure.rs` (10), `runtime.rs::read_retention_gate` (9), `observation.rs` store tests (5), `http_provider::disclosure_rendering_tests` (2), `proposer::tests` destination (1). **Mutation-checked** — breaking the task check, the step check, the identity check, single-use consumption, the size limit, the verification requirement, or the audit append each fails the suite. | **release:** any change to `ObservationStore::take_for`, `ProviderIdentity::matches`, `ProposalProvider::destination`, `retain_read_observation`, `release_observations`, or `render_disclosures`; any capability that declares ephemeral output | 2026-10-06 | **High, because this is the first data-release boundary in the build, and it is the claim ADR-0045 was written to make enforceable.** Scope is deliberately one capability's output, one proposal, one destination. What is **not** claimed: no memory subsystem, no retrieval across proposals, no semantic search, no unrestricted export — an observation informs one explicitly authorised proposal and is then gone. Single-use is enforced by **erasure** rather than by a durable consumed flag, because the store is process memory (ADR-0045 D4); a crash therefore loses content rather than restoring it. Enabling `filesystem/read-text` in `SHIPPED_POLICY` is part of this claim and was a **defect fix**: the capability menu already advertised it and policy refused it as `unknown-capability`, so the whole subsystem was unreachable for a reason unrelated to leaving it unwired. **Evidence boundary:** every test in `disclosure.rs` needs a verified sandboxed read, so it is excluded from the hosted G9 scope and runs in the ADR-0046 container, which per V-87 cannot itself obtain positive Tier-1 evidence on a GitHub runner. The gate-level controls that do not need a sandbox (renderer delimiters, the `destination` default, store eligibility, the retention gates) run everywhere. |
| **V-98** | **CLOSED — every CI lane installed an unauthenticated, mutable, root-owned executable on every push** | `scripts/run-sandbox-tests.sh:125` ran `curl -LsSf https://get.nexte.st/latest/linux \| tar zxf - -C /usr/local/cargo/bin` inside the container bootstrap, as root, before any build step: a mutable tag, no integrity check, and network content piped into a root-owned system path | **release:** any change to `scripts/install-nextest-verified.sh`, the pins in `scripts/run-sandbox-tests.sh` / `scripts/run-resource-tests.sh`, or the CI toolchain install path — re-read 2026-10-10 | 2026-10-10 | **Closed on verification, and the three defects were independent.** **(1) Mutable:** `/latest/linux` resolved to whatever upstream last published, so the lane's behaviour changed with no diff here. Replaced by an exact release, **cargo-nextest 0.9.146**, `x86_64-unknown-linux-gnu` — the version `.github/workflows/ci.yml` already pins and documents, so the project keeps *one* cargo-nextest and a container pass cannot disagree with a gate pass. **(2) Unauthenticated:** the pin is `sha256` **`682c21b777c333e96fd532e114d3a5a894e0729ab88d94c0a9f20f8419695428`**, read from the `.sha256` asset published *with* release `cargo-nextest-0.9.146`, and then **confirmed against the artifact itself** — downloaded from the release and hashed locally — so the two agreeing is evidence, not an assumption. It is a **literal**: `test-ci-toolchain-pinning.sh` fails if it becomes `${...}`, because an overrideable checksum is a suggestion. A `ORXNUD_NEXTEST_BASE_URL` mirror override **is** allowed and is safe precisely because the pin still governs — the mirror may change where bytes come from, never what they must be. **(3) Root, into a system path, from a pipe:** the download now lands in a file, is verified **before** extraction, and is installed and executed as **uid 1000** into `/home/orxnud/.local/bin`, owned by that uid — demonstrated in the real container (`orxnud 755 /home/orxnud/.local/bin/cargo-nextest`, run under `setpriv --reuid=1000 --bounding-set=-all`). **Images pinned by registry digest**, not tag: `rust:1-bookworm@sha256:114c7a4425406451c2866b6aafe69fe29b1b298832db1277d411ac73c82d04d6` (OCI **index**, so it stays immutable *and* resolves on arm64 developer hosts), read from the Docker Hub registry API and re-fetched **by digest** to confirm it resolves; the `linux/amd64` manifest it resolves to is `sha256:b36c246742b4d323472588f789601be34eb4af053255e2af53969078ee8dcec7`. **This is a registry manifest digest, not a local `docker images` ID**, which is the confusion the slice names. **Negative-tested, twice.** `scripts/test-ci-toolchain-pinning.sh` drives the **real** installer with a locally-built artifact that does not match the pin and requires nonzero exit **and** no installed binary **and** no execution; mutating the production checksum comparison to `if false` makes it report `rc=0` and *installs the bad artifact*. A second mutation -- reverting the release-asset URL to the form that 404s -- was also caught, and that one existed because the **positive** run found it: an earlier check ("does the URL mention the version?") passed against a 404, so the check now reads the URL the installer **actually requested**. Enforced as **gate G14**. **In the real pinned container**, a refusing install left no binary and the following build step never ran (container exit 1, build marker never printed), which is the ordering the criterion asks for. **Not claimed:** this closes the *supply-chain* defect only. It produces **no** Tier-1 isolation evidence, and `sandbox-integration` still reports that the environment was measured rather than that the sandbox was proven. The unauthenticated path is not merely relabelled — it no longer exists. |
| **V-99** | **The state root, the database the store opens, its sidecars and every copy of it the store makes — taken *or* adopted — are private to their owner; a database or a snapshot that cannot be made private is not opened** | The platform creates a SQLite database — and the `-wal` / `-shm` sidecars — with the process's umask applied, which under the common `022` is `0644`: **world-readable**. The state root was created by `create_dir_all` with no mode, so it was `0755`. Measured on a fresh daemon state root before this row: `755 state/`, `644 state.db`, `644 state.db-wal`, `644 state.db-shm`, `644 state.db.lock`, `700 workspace`, `600 orxnud.sock` — the socket and the workspace were private and **the database, the audit journal, the approval ledger and the whole task log were not**. Now: `orxnud_platform_fs::create_private_dir` creates the state root and restricts it to `0700` through a **descriptor** (`File::set_permissions` is an `fchmod`, so the mode changes on the object that was opened, not on whatever a name resolves to later), and `FilesystemPrivacy::restrict_file_to_owner` does the same for the database and its sidecars. `orxnud_store::alias::open_shared` / `open_exclusive` restrict the database **as part of the guarded open**, and the open is **refused** (`OpenFailure::Privacy` → `StoreError::Privacy`) when the platform cannot do it. **Both copies of the database are private, and both are private in the two ways they can exist.** (1) *Taken*: the pre-migration snapshot (`state.db.pre-migration.bak` — a full copy of every task, every proposed action, the approval ledger and the audit journal, and the artefact an operator is told to keep) and the restore staging image are restricted to `0600` **before** they are published, so a snapshot is born private rather than tightened after the fact. (2) *Adopted*: a snapshot left behind at the canonical path by an **earlier** build is `0644`, and `MigrationRunner::migrate` reuses such a file because it may be the only good copy of a database whose last migration failed. It is now made private **before** it is accepted as the recovery point: the path is observed first (the store's own link-count rule, so an inode with a second name is refused rather than having that other name's object changed too), the restriction goes through a descriptor, and the identity is re-checked afterwards so a replaced path is refused. A refusal is **fail-closed and distinct** — `MigrationError::SnapshotPrivacy` for a file that could not be made private and `MigrationError::SnapshotAliasUnsafe` for one that could not be shown to be safe — and in both cases **the snapshot is left exactly where it was**, because overwriting it to work around a permission failure would destroy the recovery point the refusal protects. `Backup::take` and `MigrationRunner::migrate` **require** the filesystem capability for all of this: a snapshot-taking API that could not restrict what it takes would be a public way to produce a world-readable copy of the user's entire durable state. **The diagnostic reports what was observed.** `--doctor` used to print `owner-only (0700 directory, 0600 database)` on the strength of a *compile-time capability check* — "this build has Unix mode bits" — which was false about the installation in front of the operator: a state root at `0755` and a database at `0644` were reported as owner-only. It now reads the modes (`orxnud_platform_fs::observe_owner_only`) and distinguishes **owner-only**, **NOT owner-only** (with the mode it saw), **absent**, **unverified** (it could not be inspected) and **not applicable** (the platform has no owner-only mechanism, so nothing was measured). It creates nothing and changes nothing: a diagnostic that repairs what it diagnoses cannot be re-read to check the repair. The **startup** banner is a different thing and still reports the **actual enforcement outcome** (`Runtime::privacy_outcome`, the result of the real `ensure_state_root` call), not a capability check. Under a `umask 0777` the requested `0700` is masked to `0000`, and a directory at `0000` cannot be opened to be restricted, so the daemon **refuses to start** — no database, no endpoint — and leaves a `0000` root the owner can `chmod` back. The full account of that case, of the residual enumeration below, and of the mutation evidence is in **A-020**; this row states the property, A-020 carries the working. Evidence: `crates/orxnud-store/tests/database_privacy.rs` (7), `crates/orxnud-store/tests/backup_privacy.rs` (4), `crates/orxnud-store/tests/snapshot_adoption.rs` (3), `crates/orxnud-daemon/tests/state_privacy.rs` (6), `crates/orxnud-daemon/tests/doctor_privacy.rs` (4), one in-crate test in `crates/orxnud-store/src/backup.rs` for the restore staging image, and one in `crates/orxnud-domain/src/platform.rs` for the `NotApplicable` contract — all driving the production paths against real files | **release:** any change to `orxnud_platform_fs::restrict_file_to_owner`, `orxnud_platform_fs::create_private_dir`, `orxnud_platform_fs::observe_owner_only`, `FilesystemPrivacy`, `PrivacyOutcome`, `alias::open_shared` / `open_exclusive`, `Backup::take`, `Backup::restore`, `MigrationRunner::migrate`, `MigrationRunner::secure_adopted_snapshot`, `Paths::ensure_state_root`, or the `--doctor` privacy report; and **event:** any new platform, or any change to the IPC endpoint's parent directory | 2026-10-21 | **High, and it was a disclosure rather than a defect in the governance model.** Everything the daemon holds about the user — every task, every parameter a model proposed to act on (including the literal text a `filesystem/write-text` proposal would write), the approval ledger, and the hash-chained audit journal — was in a file every other account on the machine could read, inside a directory every other account could list. The socket's `0600` and the workspace's `0700` were private, so the boundary looked correct from the outside while the durable state underneath it was not. Two properties are separate and both now hold: the **directory** is the boundary (the daemon restricts the root to `0700` before anything is created inside it, so the platform's umask-derived mode never matters for reachability), and the **file** is private in its own right (so the file stays private if it is copied, or the directory's mode is later loosened). **Not claimed:** this is a **Unix** guarantee. Windows has no mode bits, so the platform answers `PrivacyOutcome::NotApplicable` — a distinct answer, not a success that reads as a restriction, and the store, the audit journal and the approval ledger all **record** it rather than implying a protection they did not apply. A Windows state root inherits whatever ACL the user's per-user state root carries, and that is **not** the same as owner-only and is **unproven** here (V-29). The daemon itself does not run on Windows — the local IPC transport refuses there — so no Windows user-facing surface exists; the store's Windows use is the portability lane. **The Windows runtime behaviour of this row is NOT verified here**: the MSVC workspace check is blocked on this host by `cc-rs: failed to find tool "lib.exe"` (no MSVC C toolchain for bundled SQLite), so only `cargo check -p orxnud-domain --target x86_64-pc-windows-msvc` was run, and the `NotApplicable` arm is **compile-checked, not executed**. The portable coverage is the `PrivacyOutcome::is_restricted` unit test in `orxnud-domain` and the `NotApplicable` case in `crates/orxnud-store/tests/backup_privacy.rs`, both of which run on every platform. **Remaining, and recorded rather than assumed away.** (1) The lease lock file `<db>.lock` is created by the platform with the umask applied and is **not** restricted — it is a zero-byte `flock` target holding no data, and it is unreachable inside the `0700` root, but its mode does vary with the ambient umask. (2) The SQLite-created **staging** copy is `0644` for the duration of the copy and is restricted only afterwards; it is never published or retained before that, and it is inside the `0700` root, so it is not reachable by another local account. (3) `PrivacyOutcome::NotApplicable` is **overloaded**: `Paths::ensure_workspace` answers it for an *existing* workspace on Unix, where it means "nothing was restricted here" rather than "this platform has no mechanism". No caller reads that value today, but it is a trap for a future one. (4) A standalone `Daemon::start()` — a library consumer, not the runtime — creates the state root at the ambient umask, because `ensure_workspace` creates the root as a *parent* of the workspace; every production path goes through `Runtime::finish`, which establishes the private root first. (5) The `create_dir_all` in `orxnud-platform-ipc` was deliberately **not** changed: that crate is handed an arbitrary endpoint path, and restricting its parent would change the mode of a directory the program does not own — the daemon establishes the boundary for the state root it owns, and the socket's own `0600` remains independently correct. (6) **A symlinked snapshot path is followed, not refused.** Snapshot inspection follows symlinks, so if the canonical pre-migration snapshot path is a symlink it is the **target** that is observed, verified and restricted: the symlink itself is not refused, and the snapshot path is not explicitly required to be a non-symlink. The final acceptance review reproduced a case in which the target was the **live database**, and the restriction changed its mode from `0644` to `0600`. The effect is **tightening-only** and it requires the owner to control the protected state directory, so it is not a disclosure to another account — but the target-object substitution is a **residual**, not something this row claims is fixed. (7) **The restricted descriptor is not directly bound to the observed identity.** The adoption observes the path identity, verifies the content by opening the path, restricts a **separately opened** descriptor, and then checks the path identity again. That final check **detects** a path substitution and refuses the adoption — but the descriptor that was restricted is not directly bound to the identity originally observed and verified, so a substitution inside that window is detected after the fact rather than prevented. The final acceptance review assessed the consequence as **same-privilege and tightening-only**, not a demonstrated cross-user disclosure, and identified binding the descriptor directly to the expected identity as a possible future hardening improvement. Neither (6) nor (7) blocks the Linux MVP: both require the owner to control the protected state directory, and neither can make a path more readable. |
| **V-100** | **A pre-migration snapshot is adopted as the recovery point only when it can be shown to be a snapshot of *this* database; a snapshot that carries no identity, or another database's, is refused and left exactly where it was** | The adoption branch of `MigrationRunner::migrate` accepted any file at the canonical path (`<db>.pre-migration.bak`) that `Backup::verify` accepted — and `verify` establishes only that the file *is a database*: it opens, it passes `integrity_check`, it has a `schema_meta`, and that table has rows. None of that says *whose* it is. Measured before this row: a complete, healthy database belonging to a **different** installation, planted at the canonical path, was adopted as the recovery point; the migration failed; and the recovery the caller then performed installed the foreign database's rows over the live database — the live database's own row was gone, replaced by the other installation's, with the store reporting success throughout (`crates/orxnud-store/tests/snapshot_provenance.rs`, written so that it compiles and **fails** against the unmodified code: `left: "foreign-1", right: "live-1"`). Now: the database carries its own **provenance identity** — one row in `database_identity` (a `singleton` primary key constrained to `1`, so exactly one row; 128 bits of hex from the OS-seeded keys of `RandomState`, mixed with the time and the pid), created by the store **before the first snapshot is taken** so that every snapshot this build takes carries it, and read back inside the same `IMMEDIATE` transaction that creates it, so a concurrent creator cannot produce a second identity. `Backup::verify` now reports it (`VerifiedSnapshot::identity`), and the adoption compares it with the live database's **before it touches the file**: **no identity at all** is `MigrationError::SnapshotProvenanceMissing`, **another database's identity** is `MigrationError::SnapshotProvenanceMismatch` (both name the file and leave it in place -- including through the callers' failed-initialisation cleanup, which does not delete the canonical snapshot path at all; see A-021 part 6), and the task layer maps them to `EngineErrorKind::Unavailable` — the migration did not proceed, the schema is untouched, the operator can act. Evidence: `crates/orxnud-store/tests/snapshot_provenance.rs` (5), `crates/orxnud-store/tests/snapshot_adoption.rs` (4, one of them new), `crates/orxnud-task/src/error.rs` (1). **Mutation-checked: 6 of 6 caught, 0 unobserved, 0 skipped** — the comparison removed, a missing identity accepted, the insert overwriting an existing identity, the identity created *after* the snapshot instead of before it, the vanished-snapshot fallback removed, and the error classification changed | **release:** any change to `database_identity`, `MigrationRunner::ensure_database_identity`, `MigrationRunner::require_snapshot_of_this_database`, `MigrationRunner::secure_adopted_snapshot`, `Backup::verify`, `VerifiedSnapshot`, `MigrationError::SnapshotProvenanceMissing`, `MigrationError::SnapshotProvenanceMismatch`, `MigrationError::ProvenanceUnavailable`, or the adoption branch of `MigrationRunner::migrate`; and **event:** any change to the canonical snapshot path, or to the order in which the identity and the snapshot are produced | 2026-10-22 | **High, and the failure was silent rather than loud.** The store reported a successful migration and a successful recovery while the user's tasks, proposals, approvals and audit journal were replaced by another database's. Nothing in the running system could notice: the restore's logical verification compares the installed content against the snapshot it was handed, and both were the foreign database's — the check was working, on the wrong pair. The blast radius is the whole durable state of one installation, and the file the operator is told to keep as their recovery point is the very file that caused it. **Not claimed:** that the *restore* primitive is bound (it is not — see A-021), that the identity is a secret (it is not — it is a discriminator, stored in the clear), or that a snapshot written by a build that predates the provenance table is still adopted (it is not — it is refused, and the operator must move it aside; see A-021). |
| **V-101** | **The pre-migration snapshot path is shared between concurrent migrators of the same database, so a successful migrator's `Backup::discard()` can remove another migrator's published snapshot; that migrator's recovery obligation then names a file that is gone** | **OPEN — narrowed 2026-10-23 (A-022 amendment). The named lost-recovery-point interleaving is fixed on the production path by serialising `MigrationRunner::migrate` and by refusing to discard a snapshot the call adopted; V-101 stays open on the stale-adoption and direct-API residuals recorded in A-022. Original record follows.** `Backup::discard()` (`crates/orxnud-store/src/backup.rs:993`) removes the canonical path **by pathname**; `MigrationRunner::migrate` calls it on the success path (`migration.rs:703`). Two processes migrating the same database hold the shared lease simultaneously (`ownership.rs:530` — `try_lock_shared`; the store's own `security_state::tests::concurrent_opens_of_one_database_all_succeed` opens one database eight times at once), and SQLite's transactions serialise the **database** file, not the separate snapshot pathname. Publication is an atomic `rename` over the canonical path (`backup.rs:377`) with no lock the discard honours. The interleaving, its consequence and the proposed direction are in A-022 | **event:** any change to `Backup::discard`, `Backup::publish`, `Backup::path_for`, the snapshot decision in `MigrationRunner::migrate`, or the lease protocol in `ownership.rs`; and on any change that gives the canonical snapshot path a per-migrator name | 2026-10-22 | **Medium.** It can lose a **recovery point**, and it does so **loudly**: the other migrator's restore finds nothing (`Backup::restore` → `BackupError::Missing` → `MigrationError::RestoreFailed`), so the operator is told rather than misled. It does **not** silently replace the live database with another database's content — the file removed is a snapshot of the **same** database, and the restore fails rather than succeeding on a wrong file. It does not weaken DATA-004, whose provenance comparison runs before any adoption. **Not claimed:** that every concurrent-migrator sequence is safe — the stale-adoption residual remains and direct `Backup` callers are outside the lock (A-022). The named lost-file sequence is fixed on the production path. |
| **V-102** | **A model call on the `task/continue` route does not hold the daemon's single-writer governed mutex, so a slow model stalls no other durable-state route; and the store's own fencing, not that mutex, is what decides whether the continuation's writes are allowed** | **CLOSED by A-023.** The continuation now runs the same gather/call/persist shape as `task/ai-propose` (`crates/orxnud-daemon/src/runtime.rs`): the read, the boundary crossing and the gathering happen under the governed lock, the **model is asked with no lock held**, and the write takes the lock again. Before it, the continuation held the mutex across the provider's network round trip, so a slow model held the single mutex every durable-state route needs — and the daemon's own scheduler pass (`crates/orxnud-daemon/src/serve.rs`) with it. Evidence: `crates/orxnud-daemon/tests/continuation.rs::a_blocked_continuation_does_not_hold_the_governed_lock` and `::a_cancelled_task_cannot_receive_a_stale_proposal_from_a_blocked_continuation` (both new, deterministic: a latch, not a sleep), plus the pre-existing `::a_boundary_is_claimed_by_exactly_one_worker`, `::a_provider_failure_returns_the_task_to_its_boundary_and_is_retryable` and `crates/orxnud-daemon/tests/serve_lifecycle.rs::a_blocked_provider_does_not_stop_unrelated_requests` (the `task/ai-propose` half of the same property). **Mutation-checked: 2 of 2 caught, 0 unobserved, 0 skipped** in an isolated copy of the working tree (A-023). **Amended later the same day (the A-023 follow-up):** the one limit the correction named was closed — the claim on `task/continue` is now **renewed while the model is being asked**, every third of `EngineLimits::lease_duration_ms`, using the store's existing fenced `heartbeat` with no new authority, mutex or store role; a slow model no longer outlives its own claim, and a claim that *is* lost mid-wait (cancelled, lapsed, or otherwise no longer this worker's) ends the request in `CONFLICT` with `reason: "claim-lost"` rather than a stale write. The mechanism, its fences and its bounds are in A-023's follow-up block, which governs from that amendment on. Evidence added by the amendment: three lease tests in `continuation.rs` (the corrected survival test holds a latched provider for **three** lease durations, reads the live lease from the daemon's own database, and asserts the persisted proposal is stamped at the write rather than at the pre-wait claim; lock released between renewal ticks; cancelled-task reason pin) and **seven** engine-fence tests in `crates/orxnud-task/tests/v102_heartbeat_fencing.rs` (five heartbeat clauses plus two persistence-clock tests). **The persistence boundary is part of the fence:** `propose_action_at_write`, `complete_with_at_write` and `heartbeat_at_write` sample the clock inside the store's `IMMEDIATE` transaction, so a pre-wait timestamp no longer decides whether an expired lease is accepted. **Evidence-record correction:** the follow-up's original mutation count (8 caught, 1 honest miss, 1 equivalent) was historical and its artifacts were not preserved; it is **not** re-verified here. The persistence-boundary correction re-ran five re-runnable mutants and caught all five (0 missed), including *renewal disabled* and *the pre-wait proposal clock restored*; validation counts below are the fresh ones. Details in A-023 | **event:** any change to the lock scope of `continue_task` or `ai_propose`, to `call_provider`, to the provider timeout, to the request deadline, to `EngineLimits::lease_duration_ms`, or to the fencing in `TaskRepository::propose_action` and `TaskRepository::complete_with`; and, per the A-023 follow-up: to `TaskService::heartbeat`, the renewal tick in `continue_task`, the persistence-clock variants `TaskRepository::propose_action_at_write` / `complete_with_at_write` / `heartbeat_at_write`, or the fencing in `TaskRepository::heartbeat` and `DurableEngine::heartbeat` 2026-10-22 | **Medium, and it is a liveness/throughput consequence, not a data-integrity one.** The worst case is a *slow but successful* model holding every other durable-state route for up to the provider's own 60 s timeout (`crates/orxnud-daemon/src/http_provider.rs`: `DEFAULT_TIMEOUT`); the request deadline (120 s, `crates/orxnud-daemon/src/serve.rs`) is above it, so the call itself is not cut. Nothing on this path can install foreign data, bypass an approval, or duplicate an effect: the continuation writes a *proposal* and waits for a human, and the write is fenced by the store. **Not claimed:** (amended by the A-023 follow-up, later the same day) — with the claim renewed every third of the lease, a slow model no longer outlives its claim, so the pre-amendment residual "a model call longer than the lease lapses its own claim and is refused at the write" no longer describes the current code; what remains is that a claim lost mid-wait is reported as a `claim-lost` conflict rather than revived (pinned by `a_cancelled_task_is_not_revived_by_a_renewal`), and that the daemon-head storage-error branch of the renewal tick has no deterministic end-to-end producer (the equivalent engine-level refusal is tested in `crates/orxnud-task/tests/v102_heartbeat_fencing.rs`). The pre-amendment residual was true of the state this row CLOSED, and the A-023 follow-up block is its amendment record. **The persistence boundary is now the clock's:** the proposal, completion and renewal each read time after `BEGIN IMMEDIATE` and before the state-changing write (`propose_action_at_write`, `complete_with_at_write`, `heartbeat_at_write`), and the pre-wait timestamp is used only to claim the step and name the proposal. A test that only asserted `state = running` would not have proved the lease was live; the corrected survival test reads `lease_holder` and `lease_expires_at_ms` from the store and asserts the proposal's `created_at_ms` is at or after the instant the test released the provider. |

| **V-103** | **Claim-bound task mutations reject superseded claim generations — completion, heartbeat, proposal, verified-step advancement and effect reservation; the generation is concurrency control, not caller authentication (CONC-002)** | **Protected operations (source-inspected).** The durable counter is `tasks.claim_generation` (schema v15 `MIGRATION_CLAIM_GENERATION`, `crates/orxnud-store/src/schema.rs`; migration `version: 15`, `name: "task_claim_generation"`, `CURRENT_VERSION = 15` in `crates/orxnud-store/src/migration.rs`). It is minted as `claim_generation + 1` in the same `UPDATE` that grants a claim — `take_lease`, `claim_next_step`, `begin_execution_spending_approval`, `begin_approved_execution` — because `attempts` is per-step and reset at a completed boundary. A generation predicate appears in `complete_with_impl` (`TaskRepository::complete` / `complete_with` / `complete_with_at_write`), `heartbeat_impl` (`heartbeat` / `heartbeat_at_write`), `propose_action_impl` (`propose_action` / `propose_action_at_write`), `complete_verified_step` (via `VerifiedStep::claim_generation`) and `reserve_effect`. Completion and proposal check the generation in memory and repeat it as an `AND claim_generation = ?n` predicate; heartbeat is SQL-only; `complete_verified_step` checks the loaded row and repeats the predicate; `reserve_effect` uses an `EXISTS` preflight and repeats every predicate inside the `INSERT ... SELECT`. **Refusal is not uniform, and this row does not pretend it is.** At the store: completion (`complete_with_impl`) and heartbeat (`heartbeat_impl`) return `Ok(false)`; `propose_action_impl` returns `Err(TaskRepoError::ProposalNotInState { .. })`; `complete_verified_step` returns `Err(TaskRepoError::Corrupt(..))` when the loaded fence does not match (its zero-row `UPDATE` branch is documented as unreachable because the transaction is `IMMEDIATE`); `reserve_effect` returns `Err(TaskRepoError::ClaimFenced { .. })`. `TaskRepoError::ClaimFenced` has exactly one producer (`reserve_effect`) and is **not** a uniform fence error. At the service: a `false` completion becomes `TaskFault::Fenced`; a `false` heartbeat is returned as a value; `ProposalNotInState` and `ClaimFenced` both map to `TaskCause::Conflict`. On the wire: a stale completion is `CONFLICT` / `fenced`; a stale proposal or AI-proposal is `CONFLICT` / `conflict`; a missing generation on `task/complete`, `task/propose` or `task/ai-propose` is `INVALID_REQUEST` / `invalid-request` before the store is asked; a `Corrupt` cause would be `INTERNAL_ERROR` / `durable-state-corrupt`; heartbeat has no IPC route. **Not covered by this claim:** administrative, recovery and task-lifecycle mutations that take no generation — creation, claim and claim-mint paths, cancellation, recovery itself, approved-execution start, and effect-outcome settlement (`resolve_effect`) — do not require one, and this row must not be read as fencing them. | **release:** any change to a `claim_generation` predicate, to a mint site, to `TaskRepoError::ClaimFenced` or `ProposalNotInState`, to a fenced engine signature, to `required_claim_generation` / `task_fault`, or to migration v15; **event:** any new claim-bound task route | 2026-11-06 | **Source-inspected in this tree; the suites named here were not re-run for this correction pass.** **Directly tested, attributed per test:** `crates/orxnud-task/tests/conc002_claim_fencing.rs::same_name_reclaim_rejects_old_claim_operations` — one engine, one task, worker `same-worker`: claim, `recover`, reclaim, assert the generations differ, then the old generation's completion returns `false`, its heartbeat returns `false`, and its proposal returns `Err`; the task still shows the replacement lease, attempt and expiry, and the replacement generation then heartbeats and completes. It takes no durable proposal/event snapshot and uses no IPC. `crates/orxnud-task/tests/v102_heartbeat_fencing.rs` (7 tests) — lease edges and clocks, not generation mismatch: a held live lease renews from the renewal clock; the expiry instant and a lapsed lease are refused; another worker's lease is refused; a cancelled task is not revived; a storage failure is an error; completion and proposal `at_write` are judged by the write clock. `crates/orxnud-daemon/tests/conc002_ipc_claim_fencing.rs::conc002_ipc_same_name_claim_fencing` — one state root, one worker name, two tasks claimed by a first daemon, stopped, then recovery-reclaimed by a successor with different generations. Requests and assertions: `task/complete`, `task/propose` and `task/ai-propose` without `claim_generation` are `INVALID_REQUEST` / `invalid-request`; stale completion is `CONFLICT` / `fenced`; a stale **ordinary** proposal is `CONFLICT` / `conflict`; the current generation succeeds on each route; a completion carrying another task's generation (already stale for its own task) is `CONFLICT` / `fenced`. Every one of those refusals is checked against a full durable snapshot (task row, proposal rows, event rows) read read-only. This test does **not** exercise a stale AI-proposal: its AI-route coverage is the missing-generation refusal and current-generation success, and neither of the other two tests exercises a missing generation. `::conc002_ipc_live_cross_task_generation_fencing` — two tasks on one daemon, both held by the same worker with **live** generations arranged to differ (B's is post-recovery, A's is its first claim); asserts both rows are `running` with the expected holders and generations, then `task/complete` on B with A's **live** generation is `CONFLICT` / `fenced` with B's full durable snapshot unchanged, after which each task completes with its own generation. `::conc002_ipc_ai_propose_stale_generation_fencing` — the dedicated stale AI-proposal case: one task, G1 claimed by a first daemon, stopped, recovery-reclaimed as G2; asserts `task/ai-propose` with G1 is `CONFLICT` / `conflict` with the full durable snapshot unchanged, and that G2 reaches the provider route. Historical gap this closes: the dedicated stale-generation AI-proposal test was added in commit d83cf6c (83 added lines); the earlier same-name test covered only missing-generation and current-generation behaviour through task/ai-propose. **Mutation-tested — prior investigations, not rerun for this entry:** Controlled mutations removing generation enforcement were reported detected for completion (E1), heartbeat (H1), proposal (P1) and AI-proposal (AI1). E1, H1 and P1 were detected by `same_name_reclaim_rejects_old_claim_operations`. AI1 was detected by `conc002_ipc_ai_propose_stale_generation_fencing`, which exercises the actual AI-proposal IPC endpoint. These results are historical verification evidence; this documentation correction did not rerun the mutations. No mutation evidence exists for `complete_verified_step` or `reserve_effect`; both remain source-inspected only. **What this row does not claim:** the worker label does not authenticate the calling process; possessing a current generation does not authenticate a caller; a same-UID process with the relevant worker label and current generation is not distinguished from the original claimant by the current IPC identity model (cross-reference V-104); it does not establish per-agent authentication or same-user process isolation; and it does not establish Windows IPC or native Windows runtime coverage. |
| **V-104** | **The `worker` identity is a caller-supplied lease label, not an authenticated process identity; no per-agent authentication is implemented (D-02)** | `worker` is parsed from client JSON with `required_str(&params, "worker")` and length-checked at six routes in `crates/orxnud-daemon/src/runtime.rs`: `ai_propose` (line 1675), `continue_task` (2156), `execute_proposal` (3503), and the `tasks` dispatcher's `Method::TaskClaim` (5527), `Method::TaskComplete` (5542) and `Method::TaskPropose` (5582). The CLI supplies it as an ordinary `--worker` flag (`crates/orxnuctl/src/lib.rs` 497, 503, 521, 545, 563) and embeds it in the request JSON (`crates/orxnuctl/src/task.rs` 157, 174, 192, 206, 245); `task/claim` records the supplied identifier as `lease_holder`, and subsequent claim-bound operations supply it and compare it with that stored value. **What the transport establishes:** `SO_PEERCRED` through `orxnud_platform_ipc::peer_principal` (`crates/orxnud-platform-ipc/src/unix.rs`) fills the kernel's `ucred` — real uid, gid and pid at connect time — and `TransportPrincipal` (`crates/orxnud-platform-ipc/src/lib.rs`) retains **only `uid`**; gid and pid are discarded at that boundary. `InstallationIdentity::establish` reads `endpoint_owner_uid` from the bound endpoint, and the boundary refuses unless `principal.is_owner(owner)`. The endpoint is `0600` (`crates/orxnud-platform-ipc/src/unix.rs:223`) inside a `0700` state root. **What it does not establish:** no pid is retained, checked against a process table, or bound to `worker`; the authenticated principal is consumed as `authenticated.actor()` (`Actor::Human`, `runtime.rs:1315`) and `authenticated.user()` (`UserId::new("local")`, `runtime.rs` 1658, 2141, 5377, 5458), and is never compared with, bound to, or derived from the worker string. On Windows `LocalListener::bind` refuses (`IpcError::Unsupported`, `RefusedStream`), so no Windows identity claim is made. | **release:** any change to worker-identity handling, peer-credential use, `TransportPrincipal`, `endpoint_owner_uid`, the `0600` endpoint mode, or the introduction of per-agent authentication; **event:** any new transport or platform | 2026-11-06 | **Verified against source in this tree; these are structural properties, asserted by the absence of any binding code, rather than test-empirical ones.** **Normative principle recorded by the owner (2026-11-05), not a description of code:** agent-spawned processes are untrusted by default, including when they run as the same OS user as the daemon. **Implemented (descriptive):** the transport authenticates the installation-owner uid; the socket is `0600`; `worker` is accepted and length-checked, `task/claim` stores it as `lease_holder`, and later claim-bound routes compare it with that stored value. **Implemented limitation (descriptive):** `worker` is caller-supplied and unbound, so a process of the installation-owner uid can name any worker label; the transport's principal is a single owner, not a per-agent identity. **Not implemented (descriptive negative):** any per-agent or per-process authentication, any credential or capability token bound to a caller, and any OS-enforced isolation between agent-spawned processes and the daemon. **Separate from V-71**, which is about authority derivation: a lease or worker identity must never grant or derive capability authority. This row is about authentication; neither row implies the other. **Consequence of silent drift:** code that reasons "the caller said `worker` X, so the caller is the X agent" would manufacture authority from a string any same-uid process can write — the D-02 defect in one line. |
| **V-105** | **The reported `tree_lifetime` guarantee is aliased to the visibility probe and is not independently probed; the Linux containment mechanism is `--unshare-pid` plus `--die-with-parent` (D-03)** | Three things are distinct, and this row is only about the second and third. **Enforcement mechanism and containment behaviour** (`BwrapRunner::run`): the product argv carries `--unshare-pid` and `--die-with-parent`, and `cgroup.kill` is a redundant backstop — already recorded in **V-46**, which states that "the PID namespace is the load-bearing tree-lifetime mechanism and `cgroup.kill` is a deliberate redundant backstop" and marks governed `cgroup.kill` teeth NOT_APPLICABLE under ADR-0036. **The probe that produces the reported field:** `BwrapRunner::probe` (`crates/orxnud-platform-sandbox/src/linux.rs:129-158`) computes `visibility = bwrap_present && Self::namespace_probe()`, and then, at line 152, `let tree_lifetime = visibility;`. `namespace_probe` runs `/bin/true` through `namespace_probe_command` → `probe_command`, which builds the product argv via `build_command` and checks only the exit status; it exercises the arguments but makes no observation of descendant teardown. The in-code comment states the field "still aliases visibility rather than probing `cgroup.kill` (DOC-008/F-02), and the alias is not corrected here". **The reported guarantee:** `AvailableGuarantees.tree_lifetime` is therefore derived from a question about namespace visibility, not from a separate tree-lifetime observation, and a caller reading it as independent evidence that descendants cannot outlive the supervisor is reading a value nothing measured. The alias also feeds the `BestEffort` audit note: when `tree_lifetime` is false the recorded reason names "no cgroup `cgroup.kill` on this host" (`linux.rs:623-629`), a cause the field cannot establish. | **release:** any change to `AvailableGuarantees` construction, `BwrapRunner::probe`, `namespace_probe`, `namespace_probe_command` or `probe_command`; **event:** any new sandbox backend | 2026-11-06 | **Verified as a limitation against the source in this tree. No test asserts the alias, and none should until it is either implemented or the field is removed.** This is a **guarantee-reporting** limitation, not an enforcement one: V-46's strengthened mechanism does not make the field an independent measurement, and this row neither weakens V-46 nor repeats its evidence. It is not a Windows claim — the alias is in the Linux probe's construction, and V-46 already records Windows as NOT_PROVEN for this area. **What this row does not claim:** that `tree_lifetime` is independently probed, that the probe observes descendant teardown, or that `cgroup.kill` is the load-bearing mechanism. **Consequence of silent drift:** a caller citing `tree_lifetime` as proof of containment, or an audit record attributing an absent guarantee to `cgroup.kill`, would assert something the source does not measure. |
| **V-106** | **A state root and its workspace are validated before anything is composed from them, and the only way to reach composition is through paths that passed** | The property, and where each half lives. **Validation is descriptor-relative.** Every component from `/` down is opened with `O_DIRECTORY \| O_NOFOLLOW \| O_CLOEXEC` relative to the descriptor already held, via three `openat`/`mkdirat`/`unlinkat` wrappers in `crates/orxnud-platform-fs/src/descriptor.rs`, so a symlinked component is refused at the step where it appears rather than followed. Nothing is canonicalised up front: `std::fs::canonicalize` *follows* symlinks and would erase the evidence the walk exists to find, so the canonical path is derived afterwards from the descriptor that survived. `mkdir_with_parents` and `ensure_dir` in bubblewrap 0.8.0 are `stat()`/`mkdir()` — path-based and symlink-following — which is what makes a symlinked destination component dangerous there. **The object rules.** Every component is owned by root or the daemon's effective uid; no ancestor is writable by group or other, except a root-owned sticky parent with the sticky bit set and nothing else; the leaf is owned by the daemon and ends at `0700`. The state root is *tightened* to `0700` (preserving the behaviour an existing world-readable root always had) while an existing workspace is *required* to be exactly `0700`, because a capability may already have written into it and its mode is not the walk's to restate. **The workspace is validated independently and then checked for containment** (`is_within`, component-aware, not a string prefix) — a state root can be perfect while the workspace inside it is a symlink to the user's documents, and the workspace is what the sandbox binds. **Mount overlap is derived, not copied.** The daemon asks `orxnud_platform_sandbox::host_backed_bind_destinations()` and `bwrap_created_destinations()`, which own `build_command`, and compares in both the literal and canonical form of each destination because on a merged-`/usr` host the mount is spelled `/bin` while its content comes from `/usr/bin`. A root-owned non-writable system helper location is exempt (its content is not attacker-influenceable); the read-write workspace is not. **A consistency test** renders the real argv and asserts the two agree, and was verified to fail in both directions against a drifting implementation. **Evidence.** `crates/orxnud-platform-fs/src/state_root.rs` (`validate_dir`, ~900 lines) with 20 tests in `tests/state_root_validation.rs`; `crates/orxnud-daemon/src/lib.rs` (`prepare_state_paths`, `mount_overlap`, `PreparedPaths`) with 4 overlap unit tests and 8 boundary tests in `tests/state_root_boundary.rs`; `crates/orxnud-daemon/src/runtime.rs` (`prepare` ordering, `finish` re-verification). Two properties that needed privileges to observe were extracted so they could be tested without them, and both were **mutation-tested** — deleting the leaf ownership check fails the `/usr` case with *"is owned by another account and must be refused for ownership, not for something else"*, and deleting the host-backed loop fails `/usr/orxnud`. **Full gate:** `CI=true ./scripts/ci-gates.sh` exit 0, all selected gates passed, G12 skipped for want of a release tag; G9 2036 tests run, 2036 passed, 2 leaky, 6 skipped; `cargo clippy --workspace --all-targets -- -D warnings` clean; `cargo fmt --all -- --check` clean. | **release:** any change to `validate_dir`, `Descriptor`, `prepare_state_paths`, `mount_overlap`, `PreparedPaths`, the five `Runtime::start*` signatures, `Daemon::compose`, or `build_command`'s system-bind set; **event:** any new sandbox backend, any new bind destination, or any change to `create_private_dir` | 2026-11-08 | **Implemented and tested in this tree; not yet run against a hosted daemon.** **The five runtime constructors take `PreparedPaths` rather than `Paths` — a breaking public API change** — and `Daemon::compose` likewise. `Paths` alone no longer starts a runtime. `prepare_state_paths` is the only way to build one; the field is private, there is no `Default` and no deserialization path, and `PreparedPaths::unchecked` is `#[cfg(test)]` + `pub(crate)`, so it is unreachable outside the crate's own unit tests. `finish()` independently re-runs the *whole* validation and refuses if it errors or returns different paths — not the boundary (the type is), but the guard against the boundary quietly moving. **What this row does not claim.** It does not stop a process running as the daemon's *own* uid from renaming a component: a descriptor pins an inode, not a name, and the ownership rules exclude other uids rather than the same-uid case, which is a separate threat needing a separate service identity. Recorded in the module header rather than implied away. `openat2(RESOLVE_IN_ROOT)` is recorded as future hardening, not implemented. `#![allow(unsafe_code)]` is scoped to `descriptor.rs` — three thin wrappers, SAFETY comments, no logic in the unsafe block — and gate G4 still reports zero unsafe outside `orxnud-platform-*`. Two environment-dependent end-to-end tests **skip** rather than pass: a state root actually beneath `/usr` needs root, and a foreign-owned `0700` directory needs a second uid. Both print what is uncovered; the underlying rules are tested without privilege, as above. Fixtures that pre-created a workspace with `create_dir_all` (umask `0755`) now create `0700`, which is what the daemon creates, because the validation refuses a layout the product never produces. |
| **V-107** | **The pinned sandbox container's Bubblewrap 0.8.0 is affected by CVE-2026-87766 (`RUSTSEC-2026-0459` / `CVE-2026-119375`); the upstream fix is 0.12.0's descriptor-based path resolution, and Debian does not carry it for Bookworm** | **The affected package, and how it reaches this repository.** `scripts/run-sandbox-tests.sh:89` pins the sandbox lane's container by digest — `rust:1-bookworm@sha256:114c7a4425406451c2866b6aafe69fe29b1b298832db1277d411ac73c82d04d6` — and its bootstrap installs bubblewrap from that image's repositories (`apt-get update` at :158, `apt-get install -y -qq bubblewrap` at :159), so the version is Debian Bookworm's. **Distribution status.** The Debian security tracker lists `bubblewrap` for bookworm at `0.8.0-2+deb12u1` = **vulnerable**, trixie at `0.12.0-1~deb13u1` = **fixed**, forky and sid at `0.13.1-1` = **fixed**, and marks bookworm (and bullseye) *ignored* — the note reads *"Intrusive backport due to a complete rewrite"*. Upstream identifies 0.12.0 as the fixed version. **The upstream change.** 0.12.0 replaces setup-time pathname resolution with `openat2()` and `RESOLVE_IN_ROOT` (with a fallback for older kernels), and it does not support building a setuid bubblewrap — so a policy requiring the fix and forbidding setuid are the same requirement, not two. **The vulnerable shape, inspected in source.** The Debian source tree for `0.8.0-2+deb12u1` (bookworm, four Debian patches, none of which touch the setup sequence) was inspected: `setup_newroot()` (`bubblewrap.c:1177-1240`) calls `mkdir_with_parents()`, `ensure_dir()` and `ensure_file()` on destination pathnames, and those helpers (`utils.c:473-494`, `645-669`, `674-706`) use `stat()`, `mkdir()` and `creat()`, all of which follow symlinks; `get_newroot_path()` and `get_oldroot_path()` (`utils.c:824-830`) are bare string concatenations. **Reproduced against the installed binary** in a disposable container: the upstream advisory's `--bind` / `--dir` pattern, with the destination parent a symlink into `/oldroot`, created a directory outside the new root. **Evidence boundary:** the vulnerability is confirmed in the pinned version by source inspection and by reproduction of the upstream pattern. **What is not claimed here:** that OpenRayNux is exploitable — that is a separate row (V-108) — nor that the `resources` guarantee is affected, which this flaw does not touch. | **release:** any change to the container base image or its digest in `scripts/run-sandbox-tests.sh` or `scripts/run-resource-tests.sh`, to the `IMAGE` pin, or to the package installed by either bootstrap; **event:** any new Debian security advisory against bubblewrap in bookworm, and any change to the upstream advisory's affected range | 2026-11-10 | **OPEN — dependency remediation required.** This row is about the **package**, and it is deliberately not closed by anything in the application layer: an assertion in `prepare_state_paths` would mitigate the configuration described in V-108 but would not remediate the dependency, and this row must not be read as though it had. **0.12.0 or newer is the upstream fixed version.** For the package this pin currently records, Debian does not carry it — Bookworm is marked *ignored* and its `0.8.0-2+deb12u1` is the version in the tracker's vulnerable range — so remediation for this pin means trixie's `0.12.0-1~deb13u1` or later, or a vendor backport that is **explicitly verified** to carry the fix. That is a statement about what is currently packaged, not a claim that no distribution could backport it; a future bookworm backport would close this row on the same terms. Moving there means moving the container base, which moves the Rust toolchain this lane compiles with; that consequence has to be named in the same commit, because the digest pin exists so a toolchain change is never invisible (S-24). **Not verified:** the installed package version was not re-measured in this working tree — it is inferred from the base image plus the install command, and corroborated by an earlier probe run that installed bubblewrap in this same base. **Consequence of silent drift:** the container digest is immutable but the packages installed over it are not, so a digest move could change the installed version without any diff, which is why the pin's comments require the digest to be re-read from the registry API and the installed package version to be recorded as evidence. |
| **V-108** | **A helper installed beneath the workspace is accepted without validation, and read-text's mount order then lets workspace content supply the helper destination's parent; with a usable original-host `/oldroot` source that configuration can create a file outside the new root — three independent conditions, two of which are unresolved** | **The three conditions, each established separately.** **(1) Configuration — confirmed by source.** `prepare_state_paths` (`crates/orxnud-daemon/src/lib.rs:203`) validates the absolute path, rejects `..` and symlinked components, checks ownership, mode and sticky ancestors, and checks the workspace and helper for overlap with the mounts `host_backed_bind_destinations()` names (`linux.rs:137`, consumed at `lib.rs:308-315`). It contains **no assertion that the helper lies outside the workspace**. `sibling_executable()` (`crates/orxnud-platform-fs/src/lib.rs:848-861`) places the helper beside the daemon executable, so a daemon installed under the workspace directory puts the helper inside it. `build_command()` emits the read-only grant loop first and the read-write grant loop second (`linux.rs:1083`, then `:1088`), each entry emitted in list order. For `filesystem/read-text` both grants are read-only and the plan is `[workspace, helper]` (`read_text.rs:321-327`), so the workspace bind is emitted first and the helper bind second — **the workspace is mounted before the helper and can supply the helper destination's parent**. For `filesystem/write-text` the grants differ in *type* rather than in list order: the workspace is the only read-write grant and the helper the only read-only one (`write_text.rs:414`, `:418`), so the helper bind is emitted at `linux.rs:1083` before the workspace bind at `:1088`, and the workspace is **not** mounted before the helper. That capability is therefore not exposed by this ordering, and the distinction is which grant carries which type, not a reversal of the loops. **(2) Deployment environment — measured in the environment available.** Source resolution runs before Bubblewrap's first pivot, when `/oldroot` is an ordinary host directory; if no usable source exists there, `realpath` fails and bwrap dies before destination setup. Measured in a disposable container: `/oldroot` was absent, and both `/oldroot`-absolute and relative-climb helper sources failed there. **(3) Workspace provenance — not answered by any code inspection.** Whether an untrusted repository, archive, or other input may supply the symlink is a policy question. **When all three hold, the two resolutions diverge** (source analysis of the pinned 0.8.0, `bubblewrap.c:3134` pivot #1, `setup_newroot` at :3157/:3188, pivot #2 at :3222): the helper source resolves pre-pivot, on the host root, to the host's `/oldroot/<…>/orxnud-fswrite`, and `get_oldroot_path()` prefixes it; the destination resolves between the pivots through the staged `/oldroot` to a **different** host path, and `ensure_file()` can create the missing object there before the bind. **Measured pieces:** the upstream advisory's pattern reproduces against the installed 0.8.0; `/oldroot`-relative sources fail in an environment lacking `/oldroot`; the relative-climb arithmetic is exact. **The combined OpenRayNux-shaped sequence has not been reproduced**, because the required original-host source path was unavailable. | **release:** any change to `prepare_state_paths`, `sibling_executable`, `build_command`, the `SandboxPlan` grant construction, or the read-text grant order; **event:** any change to workspace provenance, to how `--state-root` is validated, to `Paths::workspace()`, or to the container base | 2026-11-10 | **OPEN — conditional application reachability; helper/workspace validation gap confirmed; deployment and workspace-provenance applicability unresolved. Not demonstrated as an exploit.** **V-104 does not bound this row.** V-104 excludes a hostile same-uid process mutating workspace content *during* setup; the conditional route here needs **no concurrent mutation**, because the entry can already exist when the daemon starts. Conflating the two would close a real configuration question with an exclusion that does not cover it. **What is confirmed (source):** the mount order, the absence of an overlap assertion, and the divergence between the two resolutions. **What is measured:** the advisory pattern reproduces; `/oldroot`-relative sources fail in an environment without `/oldroot`. **What is deduced:** that a usable original-host `/oldroot` source makes the destination-side creation reach the host — the mechanism is established, the end-to-end OpenRayNux execution is not. **What is unresolved:** whether any supported environment provides that source, and whether untrusted input may supply the symlink. **Not closed on the strength of the measured container:** that container lacks `/oldroot`, so its outcome shows this environment is safe, not that the configuration is safe. **Consequence of silent drift:** a future edit reordering grants, or widening which capabilities may read a workspace that a capability may write, would enlarge this without changing any path string. **Remediation is a separate decision:** an assertion that the resolved helper is not beneath the canonical workspace would close the configuration outright, and would be defensible regardless of the two unresolved answers. |

| **V-109** | **A Tier-1 execution refused because the host cannot establish the required sandbox guarantees leaves the task `running` under a live execution lease, with the approval already consumed; the task cannot be re-executed, re-approved or re-claimed while the daemon runs, and it recovers only at the next daemon start** | **Measured, end to end, over a real Unix socket and the real durable state.** The chain, each step observed rather than inferred: **(1)** The dispatch is refused with `-32043 sandbox-unavailable` and the missing guarantee named — the refusal is *correct*: a Tier-1 capability must not run unsandboxed (ADR-0035, V-49). **(2)** `SandboxRefused { certainty: NothingAttempted }` maps to `EffectStatus::NotPerformed` (`crates/orxnud-daemon/src/runtime.rs:2768-2770`), and the durable effect row is written with `status = 'not-performed'`. That status is a *warrant*, not an inference: stages 1-6 cannot have run the capability and stage 7's refusal is a positive statement that it did not (ADR-0056 Decision 4). **(3)** The approval was burned *before* execution (`crates/orxnud-policy/src/engine.rs:640-660`), so it cannot be presented again: a second `capability/approve` is refused `-32042 approval-already-consumed`. **(4)** The task is left `running` with `lease_holder` set. Re-executing the same proposal is refused **`-32041 conflict`** — *"action proposal … is task is running, not waiting-for-user"* — because `begin_execution_spending_approval` requires `WaitingForUser` (`crates/orxnud-store/src/task_repo.rs:3211`) and is reached before the dispatcher (`runtime.rs:3653` precedes `:3790`). **This is a state refusal, not a second sandbox refusal**, and the two must not be conflated. Re-claiming by another worker is refused `-32041 conflict` / `not-claimable`. **(5)** `task/cancel` *does* succeed: the task becomes `cancelled` and the lease is cleared. The task is therefore **blocked from retry and re-execution, not impossible to terminate**. **(6)** On the next daemon start, `TaskService::open()` calls `engine.recover()` before any claim is accepted (`crates/orxnud-daemon/src/task_service.rs:239`), and the task returns to `pending` with the lease cleared. `recover()` selects `state = 'running' AND lease_holder IS NOT NULL` (`task_repo.rs:3643-3645`) — **no expiry predicate**, so a live lease is reclaimed too — and its uncertainty test excludes the attempt-1 effect precisely because its status is `not-performed` (`task_repo.rs:3674-3683`). The task is then claimable as **attempt 2**, and a **fresh** proposal and approval are required: the old digest was burned. Attempt 2 reaches the dispatcher and receives the same `-32043` refusal, and a **second** effect row is written for it (`attempt_no = 2, status = 'not-performed'`), so the attempt-1 record does not block the retry and does not make the new attempt uncertain. **The two `idempotent` columns are different fields and must not be read as one.** `tasks.idempotent` answers *may this task be re-run as a unit* and comes from `kind.idempotent_by_default()` (`task_repo.rs:1261`); `task_effects.idempotent` answers *would running this capability again duplicate something* and is the capability's own declaration (`task_repo.rs:627-632`). The recovery predicate reads `e.idempotent` — the effect's field. The observed rows are `tasks.idempotent = 1` and `task_effects.idempotent = 0`, and both are correct. **`TaskService::shutdown()` can reclaim leases too** (`task_service.rs:420-441`) but has **no production caller**: its only call sites are `task_service.rs:586` and `:592`, both inside `#[cfg(test)] mod tests`. `Runtime::serve` passes the endpoint socket path as `cleanup` (`runtime.rs:545`, `:802`, `:972-981`), not task recovery. **An orderly daemon shutdown is therefore not an established recovery route for this task**, and the recovery sequence is a *restart*, or an explicit call that nothing in production makes. | **release:** any change to `begin_execution_spending_approval`, to the `not-performed` classification, to `recover()`, to `TaskService::open()`, or to the task-state fence in `propose_action`; **event:** any change to what a sandbox refusal leaves behind | 2026-11-11 | **OPEN — an availability and recoverability gap, not an execution or disclosure defect.** The refusal is correct and fail-closed, the effect is recorded as a proven absence, and no side effect is duplicated. What the gap is: on a host that cannot isolate, a task whose Tier-1 capability was refused stays inert while the daemon runs — it holds a lease, its approval is spent, and it cannot be retried, re-approved or re-claimed; only `task/cancel` or a daemon restart changes that. The durable rows do not say why, and the task looks merely busy. **Not demonstrated as a wedge**: the restart path recovers it, and the cancel path ends it. **What is not claimed:** that this is a security problem, that any effect could have been duplicated, or that a user is permanently stuck. **Recorded per operating rule 5** because the gap is invisible in the durable state and would be found only by a user waiting on a task that will never move. **Evidence:** `crates/orxnuctl/tests/cli_e2e.rs` — `a_sandbox_refusal_leaves_the_task_cancellable` (all five steps, each with its measured class) and `a_sandbox_refusal_recovers_on_the_next_daemon_start` (the restart route, attempt 2, and the second `not-performed` effect row). Both spawn the daemon with a `PATH` that excludes `bwrap`, so they exercise the refusal on any host. |

| **V-110** | **The G9 refusal diagnostic could not fire: `printf '%s' "$out" | grep -q "$refusal"` lets `grep` exit at its first match, the producer take SIGPIPE, and — under `set -o pipefail` — the pipeline report 141 instead of grep's 0, so the `if` was false on a match and true on a miss** | **Measured against the real captured CI output.** The G9 output was 486,668 bytes with the refusal string at byte 34,938 — 7.2% through — so `grep` found the match long before the producer finished writing, the producer was still alive to be killed, and the pipeline returned **141** (`PIPESTATUS=(141,0)`). `grep` alone on the same bytes found the string; `printf` alone returned 0. Replaying the exact gate line against those bytes: the diagnostic **did not fire**. The behaviour is **size-dependent**, which is why it survived on short inputs: with the output small enough to be written whole before `grep` reads it, no SIGPIPE occurs and the pipeline happens to work. **The same shape was latent in three other places in the gate script**, including G1's crate-layering check — there it could not mask a violation, because a violation means *no* match, and `grep -q` then reads the whole input, so the producer is never killed; but it was correct only by accident, and 141 and 1 are indistinguishable to the `!` that inverts them. **This is a false-negative class, not a false-positive one**: the gate that was supposed to name the problem was silent about it. **Fix:** one shared implementation in `scripts/gate_lib.sh` — `gate_contains` (literal), `gate_matches` (regex) and `gate_contains_line` (whole line, for the layering check) — each using a here-string, so there is no pipeline and no producer left to kill. **The fix is pinned by self-tests, not by inspection:** `scripts/gate-selftest.py` drives the *same* helper the gates call, on an output large enough to trigger the old failure, in both directions, and `scripts/check-gate-integration.py` proves the gate script is actually wired to it — because a helper-only self-test would pass with the gate reverted to the pipeline form, the helper still correct and the gate no longer using it. | **release:** any change to `scripts/gate_lib.sh`, to the gate script's use of it, or to the shape of the refusal diagnostic; **event:** any new substring search added to the gates | 2026-11-11 | **FIXED — the diagnostic fires.** The shared helper detects the refusal in a large output, does not detect a large output without it, and detects it when it comes last. The structural check rejects a pipeline restored at **any** of the four sites, a gate script that does not source the helper, and a gate script that uses neither helper — each verified by weakening the real file and watching the check fail. **The pointer is restored:** the gate now names the suite that needs a real sandbox instead of reporting a bare `tests failed`. **What this row does not claim:** that the diagnostic had been firing and someone suppressed it. It never fired. The failure was silent, which is why three CI runs reported `tests failed` with no indication of the real cause. |
| **V-111** | **Credential values could escape through `SecretLookup` Debug and through store/backend error strings in CLI, provider and broker diagnostics; prefix-based redaction did not cover unknown token formats such as `gsk_`.** | `SecretLookup` derived `Debug` over `Zeroizing<String>`, whose formatter prints the value; `orxnuctl/src/provider.rs::redact_store_error`, `orxnud-daemon/src/http_provider.rs::sanitise` and `credential_state`, and `orxnud-capability/src/credential.rs::resolve` could propagate raw backend text. Reproduction used four synthetic sentinels (Groq-shaped, OpenAI-shaped, GitHub-shaped, unmarked) only: five focused tests failed before the fix and passed after it. | **fixed** | 2026-12-04 | `SecretLookup` now has a manual redacting `Debug`; all affected boundaries return fixed category strings and never echo backend text; G10 rejects `gsk_`-shaped material and emits `path:line` only. Evidence: `cargo test -p orxnud-domain --lib` 84 passed, `orxnuctl --lib` 76 passed, `orxnud-capability --lib` 301 passed, `orxnud-daemon --lib` 248 passed, `credential_hygiene` 13 passed (includes `tracing_events_never_emit_credential_material`, which installs a thread-local `tracing::Subscriber` with an in-memory field visitor and a `?`-field positive control so a vacuous capture cannot pass), `scripts/gate-selftest.py` 183/183, canonical `CI=true RUSTFLAGS="-D warnings" ./scripts/ci-gates.sh` exit 0 with G12 skipped (no release tag). The historical incident mechanism remains **NOT VERIFIED**: the investigation did not establish that this source path produced the reported disclosure; the reported exposure was via an external keyring diagnostic. No real credential was retrieved, printed or contacted. | **release:** any change to the affected Debug impls, boundary redaction, G10, or diagnostic guidance | 2026-12-04 | **Medium, fixed at the boundary.** No v1.0.0 or v0.5.0 stability claim is made from this row alone; targeted tests and gate self-tests were run, not full hosted CI. |
| **V-112** | **A chunked HTTP response was passed to `serde_json` with its chunk-size prefix still attached, so a valid OpenAI-compatible answer from a hosted provider was reported as `provider-response-malformed`.** | `read_http_response` decided framing only from `Content-Length` and otherwise read to EOF (`crates/orxnud-daemon/src/http_provider.rs:381-444` before this row). A `Transfer-Encoding: chunked` body therefore arrived at `parse_response` with hex size prefixes and trailers; `serde_json::from_slice` rejected it. Reproduced on a loopback TCP fixture before the fix: `MalformedResponse("the body was not JSON")`, exactly the reported failure shape. | **fixed** | 2026-12-04 | Strict in-place dechunker in `read_http_response`: framing from headers, bounded wire and decoded sizes, chunk extensions, trailers, one-byte fragmentation, zero chunk returning without EOF, refusal of conflicting/duplicate framing, unsupported codings, bad/overflowing sizes, bare LF and truncation. `ProviderError::Framing` gives framing a distinct machine-readable reason. Independent review added RFC 9112 §6.3 `NoBody` handling: 1xx, 204 and 304 responses end at their header block even when they declare framing, so a forged body cannot reach the JSON parser. Evidence: `cargo test -p orxnud-daemon --lib` 262 passed, `--test http_provider` 25 passed (loopback chunked regression), `--test https_provider` 12 passed (chunked over a real TLS loopback with pinned CA), `--test credential_hygiene` 13 passed. | **release:** any change to `read_http_response`, `framing`, `decode_chunked`, `parse_chunk_size`, or the `Framing` reason; **event:** a new provider reporting chunked or compressed responses | 2026-12-04 | **Medium, fixed in the shared adapter.** A hermetic fixture proves the framing path; it does **not** prove compatibility with any external provider. No external provider was contacted and no real credential was used. No v1.0.0 or v0.5.0 stability claim is made from this row alone. |
| **V-113** | **The one-step TUI made the operator type task ids, worker labels, claim commands, proposal ids and RPC-shaped keys; cancellation was a single bare `c`, contrary to OD-007.** | `crates/orxnu-tui/src/app.rs` exposed n/w/l/p/i/a/e/x and `main.rs:106` mapped bare `c` straight to `task/cancel`. The work was choreographed separately in the TUI and the CLI. | **fixed** | 2026-12-05 | A thin shared facade `orxnuctl::workflow` composes `task/create -> task/claim -> task/ai-propose -> capability/preview -> capability/approve -> task/execute` with internally generated ids and the daemon's own generation; `orxnu-tui::conversation` owns only composer, transcript, scroll and toggles. Normal rendering hides internal ids; advanced mode alone shows them. The shared staged approval is reused, geometry gating and decline are preserved, prose is never approval, and an ambiguous reply latches `no_replay`. Cancellation is two-stage with three distinct outcomes and no fabricated stop evidence. Evidence: fake-RPC workflow tests (14 passed) including collision retry, ambiguous creation, incomplete claim, provider refusal, review gating and OD-007; TUI composer/rendering/scroll tests (7 passed) and key tests (2 passed). Full `cargo test -p orxnu-tui` 80 + 38 passed. | **release:** any change to `orxnuctl::workflow`, to the conversational renderer, to the command-key mapping, or to the cancellation stages | 2026-12-05 | **Medium, implemented and unit-tested.** No PTY run and no live daemon fixture were used for this row; no claim of terminal behaviour on a real host beyond Ratatui's in-memory backend. |
| **V-114** | **The conversational TUI was silent on first launch, Alt actions were swallowed by the composer, scrolling was reset by every key, advanced mode could not be exited, and startup errors were not rendered.** | P2.1 investigation traced these to `crates/orxnu-tui/src/main.rs` (generic `Char` arm before Alt arms; unconditional `follow_bottom()`; legacy renderer branch; `app.notice` not passed to `conversation::render`) and `crates/orxnuctl/src/workflow.rs` (`Press c again` text). | **fixed** | 2026-12-05 | Welcome block replaces the empty state; placeholder, visible caret and one contextual hint line; Alt+y/d/e/c and Ctrl+Shift fallbacks handled before generic insertion; explicit End bottom-follow with preserved scroll position; one renderer for normal and advanced modes with Ctrl+D both ways; startup/daemon notices forwarded with safe next steps; provider errors rendered as plain language in normal mode with exact categories in advanced mode; review card shows daemon-supplied disclosure ceilings and never the challenge. Evidence: `cargo test -p orxnu-tui` 86 lib + 42 bin passed; `cargo test -p orxnuctl --lib` 90 passed; P0 `credential_hygiene` 13 passed; clippy with `-D warnings` and canonical gates pass (G12 skipped, no release tag). | **release:** any change to the conversational renderer, key ordering, scroll semantics, advanced toggle or notice presentation | 2026-12-05 | **Medium, implemented and unit-tested with Ratatui TestBackend.** No PTY run and no live daemon fixture were used; no claim of real-terminal behaviour. |
| **V-115** | **The conversational renderer concentrated styling, layout, text building and geometry in one 1,102-line module, redrew unconditionally at the poll rate, and measured the approval card on every pass.** | `crates/orxnu-tui/src/conversation.rs` (pre-Phase-A: 1,102 lines; `render` at `:617-767`; `review_required_height` at `:599-613`), `crates/orxnu-tui/src/main.rs:70-92` (unconditional draw + per-pass geometry). | **fixed** | 2026-12-06 | Renderer split into `conversation/{mod,theme,widgets,geometry,screen}.rs`; semantic themes with dark/light/high-contrast/no-color and environment selection; state always also signalled in text; display-width caret via `Span::width()`; one authoritative `geometry::measure` shared by render and gate; frame-fingerprint redraw and change-driven geometry. Evidence: `cargo test -p orxnu-tui` 99 lib + 43 bin passed; clippy `-D warnings` exit 0; P0/P1 suites unchanged (credential 13, http 25, https 12, protocol 30 passed). | **release:** any change to theme selection, layout constraints, caret calculation, geometry or frame-key | 2026-12-06 | **Medium, implemented and TestBackend-tested.** No PTY, real-terminal colour or contrast measurement; no external provider evidence. |
| **V-116** | **The TUI could not show which AI provider or model the daemon was actually configured to use, and unrecognised endpoints could not be reported without inventing a brand.** | Pre-Phase-B source: `crates/orxnud-daemon/src/main.rs` startup-only provider flags, one `Runtime.proposer` slot, and no provider/status RPC (`orxnud-protocol/src/method.rs` had 19 methods). | **fixed** | 2026-12-06 | Added closed `provider/status` method (20 methods), a read-only runtime arm, `ProviderStatus` on `ProposalProvider` with scripted/remote/not-configured states, conservative provider labelling (OpenRouter, Groq, OpenAI, otherwise `Custom OpenAI-compatible endpoint`), safe credential category from `credential_state()`, hostile-endpoint refusal via `destination_display`, and TUI header + read-only Alt+s settings view. Evidence: `cargo test -p orxnud-protocol` 31 passed; daemon lib 264 passed; `http_provider` 25; `https_provider` 12; credential hygiene 13; TUI 100 lib + 46 bin passed; clippy `-D warnings` exit 0. | **release:** any change to `provider/status`, `ProviderStatus`, provider labelling or credential category | 2026-12-06 | **Medium, implemented and TestBackend-tested.** No live daemon integration, no PTY, no external provider request; no switching or catalogue claim. |
| **V-117** | **A successful `task/ai-propose` reply with `completed: true` and no proposal was reported to the operator as a missing proposal id and latched `no_replay`, although ADR-0047 defines `done` as a legitimate deterministic completion.** | `crates/orxnuctl/src/workflow.rs::submit` treated every `Ok` reply without `proposal.proposal_id` as a failure (`no_replay = true`, `"The provider reply had no usable proposal id; nothing was approved."`); daemon `runtime.rs::ai_propose:2019-2049` completes the task and returns no proposal for `ProposalOutcome::Done`. | **fixed** | 2026-12-06 | Added typed `AiProposeOutcome::{Proposal, Done}` and `classify_ai_propose_reply`: requires `completed: true` **and** `state == "completed"`, rejects contradictory completion-plus-proposal, wrong types, missing/invalid task association, empty proposal ids, invalid/overlong/control-character summaries; Done emits `EventKind::Result` "OpenRayNux completed this task. No action or approval was required." plus optional bounded summary, clears claim-bound proposal context, sets `Phase::Done`, does not latch, and permits a subsequent independent request. Definite refusals preserve reason; ambiguous transport still latches. Evidence: `cargo test -p orxnuctl --lib workflow` 23 passed; TUI 101 lib + 46 bin passed with a rendered-result assertion. | **release:** any change to `classify_ai_propose_reply`, Done handling or the completion event | 2026-12-06 | **Medium, implemented and TestBackend-tested.** No live daemon or external provider evidence; no latch redesign beyond this Done case. |
| **V-118** | **Phase 2A client workflow and TUI renderer misclassified step boundaries, refused pre-dispatch / `InspectPreview` failures inconsistently, accepted `proposal.attempt_no == 0` / malformed execution results, coupled `cancel_in_doubt` to execution ambiguity, hid recovery context behind provider hints / truncation, and omitted visible states from `FrameKey`.** | Audited across `crates/orxnuctl/src/workflow.rs` and `crates/orxnu-tui/src/conversation/{mod,screen,widgets}.rs` against daemon `runtime.rs` & `task_repo.rs` (`V-113`, `V-115`, `V-117` follow-on): (1) `valid_execution_result` inverted `attempt_no` vs `task.attempts` on `awaiting-next-step` boundaries; (2) `submit()` mapped `ApprovalSubmission` `PreSendUnavailable`/`Refusal` too loosely, conflated `InspectPreview` failures with irreversible approvals, and could not carry `StepBoundary`; (3) `execute()` treated all post-approval refusals as `ExecutionMayHaveOccurred`; (4) `cancel()` could clear prior `no_replay` or stay latched on pre-send errors; (5) `friendly_event_text` matched lowercase substrings and middle-elided combined warnings under `safe_text`; (6) `FrameKey` omitted `phase`, `done_outcome`, `recovery_cause`, cancel state, `outstanding` contents/overflow, `render_revision`, `new_output`, `composer_cursor`, and `notice_is_error`; (7) overflow guidance hardcoded `--worker tui`. | **fixed (Phase 2A.1 client/UI slice; daemon `F-DLM1`/`F-DLM2` untouched)** | 2026-12-08 | **Client workflow (`crates/orxnuctl/src/workflow.rs`):** repaired `valid_execution_result` (`proposal.attempt_no >= 1`, `steps + 1`, matching `task`/`step` counters, `"completed"`/`"awaiting-next-step"`, `task.attempts == 0` allowed at boundary, settled unverified shapes); added `RecoveryCause` (ordered `ExecutionMayHaveOccurred > ExecutionPreparationNeedsRecovery > ApprovalMayBeCommitted > TaskNeedsInspection > PreviewNeedsRecovery`), `DoneOutcome`, `OutstandingKind`/`OutstandingWork` (cap 3, `StepBoundary` priority, `outstanding_overflow` never blocking a 4th `StepBoundary`), structured `Event` metadata (`reason_code`, `unresolved_warning`, `recovery_cause`), `render_revision`, stage/origin/boundary classifiers (Option B `PreviewNeedsRecovery`, `"approval-already-valid"` -> `NeedsReconciliation`, `ExecutionPreparationNeedsRecovery` pre-dispatch vs `ExecutionMayHaveOccurred`), and independent cancellation retaining prior `no_replay` on `cancelled: true`. **TUI (`crates/orxnu-tui/src/conversation/{mod,screen,widgets}.rs`):** recovery/cancel-aware wrapped headers (tested at `40x12`), non-truncating two-line error + provider guidance, contextual hints respecting `cancel_in_doubt` and `no_replay`, ID-free `Earlier work:` in Normal vs sanitized IDs/`worker=` in Advanced, overflow CLI guidance using `<TASK_ID>`/`<WORKER>` and noting `orxnuctl task list` omits worker identity, welcome suppression on open `outstanding`/overflow, and complete `FrameKey`. **Evidence:** `orxnuctl::workflow` 43/43; `orxnu-tui::conversation` 36/36 (including Ratatui `TestBackend` multi-step & 40x12 tests); `orxnu-tui` 109 lib + 46 bin; real-daemon Tier-0 multi-step R8 test `crates/orxnuctl/tests/phase2a1_workflow_e2e.rs` 1/1 (`text/word-count` `awaiting-next-step` -> replacement preserving `StepBoundary` -> `task/continue` -> step 2 `completed` with loopback TLS `FakeProvider` & synthetic credential); `phase1_done_tui_e2e` 1/1 (host rustup, detached from 80x24 `/dev/tty`); daemon `uncertain_outcome` 16/16, `expiry` 12/12, `taxonomy` 14/14 (`tier1_executable: yes`); `CI=true RUSTFLAGS="-D warnings" ./scripts/ci-gates.sh` passed G1–G7, G9 (`2347 passed, 7 skipped`, 36/36 coverage paths), G10, G13 (183/183), G14 (16/16), G15–G17; G8 & G11 failed on pre-existing `serde_json 1.0.151` advisories (`RUSTSEC-2026-0649`, `RUSTSEC-2026-0650`); G12 skipped (no release tag). **Not claimed / open boundaries:** daemon-side `F-DLM1` (`orxnud-store`) & `F-DLM2` (`orxnud-daemon`) untouched for Phase 2B; `Cargo.toml` unmodified so multi-step daemon & `TestBackend` UI suites are separate crates rather than one PTY harness; `scripts/mutate.sh` not run (requires clean tree). | **release:** any change to `valid_execution_result`, `RecoveryCause`, `DoneOutcome`, `OutstandingWork`, `classify_approval_failure`, `classify_execute_refusal`, `cancel`, `FrameKey`, or overflow CLI guidance; **event:** Phase 2B daemon multi-step recovery changes | 2026-12-08 | **Medium-High, verified end-to-end on client/UI + Tier-0 real daemon; Phase 2B daemon items remain open.** Preserves all `no_replay` safety invariants without weakened gates, live credentials, or external provider contact. |

| **V-119** | **`task/cancel` had only one success shape: a committed-but-unfinished cancellation was returned as an internal error, while a successful RPC could still be presented as completion by a client that only read `cancelled`. Phase C added the typed outcome; the independent Phase C audit then found false-completion construction paths (Tx2 zero-row returning Completed with a fabricated `cancelled` event, hardcoded daemon booleans over unvalidated snapshots, bool-only CLI heading), an unfenced settlement path, missing revocation on known-commit-unknown, duplicate request events, no in-session reconciliation, and legacy partial misclassification.** | `TaskRepository::request_cancel` wrote `cancel_requested_at_ms` in transaction 1 and converged to `cancelled` in transaction 2, but collapsed both boundaries into `Result<(), TaskRepoError>`. Phase C typed the boundaries; Phase C.1 found transaction 2 still returned `Completed` and logged `cancelled` when both UPDATEs matched zero rows, `TaskService` accepted snapshots without validating id/state/fence, `Method::TaskCancel` hardcoded `cancelled`/`cancel_requested` for Completed and Requested, `complete_verified_step` never read `cancel_requested_at_ms`, a known-commit unknown outcome skipped in-memory revocation, repeated Tx1-only requests appended duplicate `cancel-requested` events, workflow/TUI latches had no fresh-inspection reconciliation (and the advertised `r` key typed into the composer), legacy no-outcome replies were classified from the bare boolean, malformed outcome words silently downgraded to legacy, and `last_known_state` named a pre-attempt snapshot as if current. | **fixed (Phase C.1)** | 2026-12-09 | Phase C.1 corrections, each regression-tested: store Tx2 now counts transitioned rows, re-reads state on the zero-row path, classifies terminal as `AlreadyTerminal` and row-gone as the now-reachable `RequestRecorded`, inserts no `cancelled` event without a transition, dedupes `cancel-requested` events, clears both lease columns on the fallback path, and read-backs the fence after a Tx1 commit error (`CommitUncertain` when unreadable); `complete_verified_step` refuses `TaskCancelled` inside its IMMEDIATE transaction before any result insert (effect settlement in `resolve_effect` already happened and stays callable); the task service validates snapshot id/state/fence before Completed or Requested and downgrades mismatches to Requested or Unknown; the daemon derives both booleans from the validated snapshot; a typed known-commit proof revokes only the target task's authorizations and challenges when the snapshot is unreadable, without fabricating a row, and refuses when no commit is established; the CLI requires matching id plus persisted `Cancelled` state for the completed heading, treats present-but-malformed outcome words as unknown, classifies legacy replies from snapshot state and fence, and validates task identity for every outcome; workflow cancellation is one typed `CancelState` (Idle/Requested/InDoubt/Refused) with a real `Alt+i` inspection through `task/list` that reconciles only on a fresh id-matched snapshot and never auto-retries; the TUI gained a distinct refused header and hints naming the real `Alt+i` action. Evidence: store `detailed_cancellation_zero_row_tx2_is_not_completed_and_logs_no_cancelled_event`, `detailed_cancellation_deleted_row_is_request_recorded_without_duplicate_events`, `repeated_tx1_only_request_dedupes_cancel_requested_event`, `tx1_failure_before_commit_records_no_fence`, `a_cancel_requested_task_cannot_advance_a_verified_step` passed (store lib 408 passed, 1 ignored); daemon `phase_c1_unknown_with_known_commit_revokes_only_target_task` passed, full daemon lib 285 passed and tasks integration 39 passed in a correct helper layout (283 passed plus the same 2 environmental helper-discovery failures under cargo's build-out layout), socket `cancellation_outcomes_are_distinct_over_the_socket` passed; CLI render tests 12 passed and workflow tests 55 passed including legacy-partial, malformed-outcome, wrong-task, inspect-resolves-pending, inspect-clears-doubt, inspect-failure-retains-doubt cases; TUI 114 lib plus 47 bin passed including `alt_i_inspects_and_reconciles_a_pending_cancellation` through the real key handler; copied-layout CLI E2E 44 passed with the one pre-existing Phase A sandbox-reason assertion (`a_sandbox_refusal_leaves_the_task_cancellable`, expecting `approval-already-consumed`, receiving `proposal-already-decided`) unchanged from the Phase C baseline; `cargo fmt --check`, workspace clippy `-D warnings`, `cargo build --bins`, G2/G2d/G13 with 183 gate self-tests all passed. Phase C.2 (AUD-01..04) replaced inferred latch ownership with explicit `cancel_recovery_owned` provenance recorded only when cancellation latches a clean session (foreign `TaskNeedsInspection` refusals now survive cancel inspection, proven by `inspect_does_not_clear_execution_owned_recovery_restriction` and `inspect_does_not_clear_approval_owned_recovery_restriction`); replaced the boolean proof constructor with task-service-minted `CommittedCancelRequestEvidence` (private constructor, no Clone/Copy, single governed revocation call site); made inspection reject missing/malformed `cancel_requested_at_ms` without mutation (`inspect_malformed_fence_field_preserves_state`); and classified Tx1 commit-error read-backs exactly (row-gone is NotFound, no-write terminal paths re-read before classifying; `commit_error_readback_classifications_are_exact`).  | **release:** any change to `CancellationOutcome`, `request_cancel_detailed`, `complete_verified_step`, `cancel_task_outcome`, `revoke_committed_cancel_request`, `Method::TaskCancel`, `render_cancel`, `classify_cancel_reply`, `inspect_task` or the cancellation renderers | 2026-12-09 | **Medium, implemented and tested; no claim of universal recovery.** Known-commit revocation is by task-id proof from the store disposition, never a fabricated row; an unconfirmed commit revokes nothing and reports unknown. No PTY run was performed (TUI evidence is the real key handler plus TestBackend rendering); mutation testing and G9 were not run; CLI exit codes are unchanged pending OD-008. |
| **V-120** | **Phase C.1 left four defects: cancellation inspection could clear a foreign `no_replay` latch by inferring ownership from flag shape; revocation proof could be minted from a bare boolean; inspection treated a missing `cancel_requested_at_ms` as unfenced; Tx1 commit-error edges mislabeled row-gone and early-terminal outcomes.** | The C.2 record: `Session::cancel_recovery_owned` in `crates/orxnuctl/src/workflow.rs` records the `(disposition, cause)` tuple a cancellation attempt introduced from a latch-free session; `cancel_owns_recovery` additionally requires tuple equality and both uncertainty flags false, resets at all five wholesale recovery-clear sites, and a complete setter inventory (independently audited 2026-12-09) shows no reachable foreign identical-tuple setter in the latched state — `submit` and `execute` are `no_replay`-gated, `decide` is phase-gated, and only `inspect_task`'s own ownership-neutral branches re-set the tuple. `CommittedCancelRequestEvidence` (`crates/orxnud-daemon/src/task_service.rs`) has a private field, a constructor private to that module, and no Clone/Copy; it is minted at five sites in `cancel_task_outcome` where the store disposition or an in-call durable fence observation establishes the commit, and consumed once under the governed mutex (`crates/orxnud-daemon/src/runtime.rs`). Inspection fence parsing requires explicit null or a valid non-negative integer; absent/string/bool/float/negative values mutate nothing. Tx1 commit-error read-back is classified by `classify_tx1_commit_readback`/`classify_terminal_readback` in `crates/orxnud-store/src/task_repo.rs` (row-gone is NotFound-shaped; no-write terminal paths re-read before classifying). | **fixed (Phase C.2)** | 2026-12-09 | Evidence, independently re-run 2026-12-09: `inspect_does_not_clear_execution_owned_recovery_restriction` and `inspect_does_not_clear_approval_owned_recovery_restriction` pass (both were executed failing against the pre-C.2 predicate during implementation); `inspect_preserves_restriction_introduced_after_cancellation`, `inspect_resolves_pending_to_cancelled`, `inspect_reconciles_pending_and_clears_doubt_on_no_request`, `inspect_malformed_fence_field_preserves_state` pass; `phase_c1_unknown_with_known_commit_revokes_only_target_task` passes through the typed-evidence path; `commit_error_readback_classifications_are_exact` pins both classifier tables. Suites: store 409 passed 1 ignored, daemon lib 285 passed in copied layout (283 plus 2 environmental under cargo layout), daemon tasks 39 passed copied, CLI lib 147 passed, TUI 114 lib plus 47 bin passed.  Owner decisions (2026-12-09): OD-027 accepts the R-01 P3 phase-invariant limitation for v0.5.0, OD-028 accepts the R-02 COMMIT-injection evidence limitation for v0.5.0, and OD-029 carries forward the Phase B.1 acceptance for R-03 (see `docs/19-owner-decisions.md`). These decisions record accepted limitations; they add no test coverage and do not reclassify any unexecuted check as verified. Original test results above are unchanged. | **release:** any change to `cancel_recovery_owned`/`cancel_owns_recovery`, `CommittedCancelRequestEvidence`, `inspect_task` fence parsing, or the Tx1 commit-error classifiers | 2026-12-09 | **Medium, implemented and tested.** Residuals recorded as OD-027 (decide guard is phase-invariant-based), OD-028 (genuine COMMIT error unexecuted; rusqlite 0.41.1 source evidence plus read-back), OD-029 (row-based proof constructor is the accepted B.1 limitation). No PTY run. |
| **V-121** | **No Linux MVP gate evidence existed for the current cumulative tree (branch `fix/windows-test-cfg-v0.5.0`, HEAD `c1abba0`, 33 modified tracked files plus untracked `cancellation.rs`); the qualification already recorded in `docs/21` was measured on a different branch and tree.** | Phase D (2026-12-09, Fedora 45, Linux 7.3.4 x86_64, rustc/cargo 1.100.0) ran the canonical script `CI=true RUSTFLAGS="-D warnings" ./scripts/ci-gates.sh` plus the component suites. Passed: G1 format, G2, G2d, G3, G4, G6 clippy, G7, G10, G13 (183 gate self-tests), G14, G15 rustdoc, G16, G17; `cargo fmt --check` exit 0; workspace clippy `-D warnings` clean; component suites protocol 32, store 409 plus 1 ignored, task 270 plus 5 ignored across 17 suites, CLI lib 147, TUI 114 lib plus 47 bin. Not passed: G5 (wasm32-unknown-unknown not installed), G8 (`cargo-deny` not installed), G11 (`cargo-audit` not installed), G12 (`cargo-semver-checks` not installed; no release tag exists in any case), G9 (fails in its coverage-provenance pre-step because the test binary sits under `target/debug/build/…/out/` with no sibling `hostile_helper-*` binary — the established environmental layout mechanism; the same mechanism proven environmental for daemon suites by copied-layout passes: daemon lib 285/285, daemon tasks 39/39). | **not verified — blocked gates** | 2026-12-09 | Full log retained in the Phase D session (`/tmp/opencode/phase-d-ci-gates.log`, outside the repository); summary line: `5 failed: G5 G8 G9 G11 G12`, script exit 1. Copied-layout component evidence: daemon lib 285 passed 0 failed, daemon tasks 39 passed 0 failed, CLI E2E copied-layout 45 passed, 0 failed after the Phase D.3 authorized correction (V-122 now VERIFIED copied-layout; native layout remains environmental NOT VERIFIED). Native cargo-layout daemon lib: 283 passed, 2 failed (the same environmental helper-discovery pair).  Phase D.7 (2026-12-09): OD-030 Option B adopted by the owner — readiness gates are G1–G11 and G13–G17; G12 is a publishing prerequisite (pending publishing verification, not a failed readiness gate, and not required for a pre-publication readiness declaration). The G5/G8/G9/G11 blockers above are unchanged; overall status remains NOT VERIFIED / BLOCKED. | **release:** any change to `scripts/ci-gates.sh`, `.github/workflows/ci.yml`, toolchain pins, or the documented v0.5.0 gate set in OD-025/docs/21 | 2026-12-09 | **Blocker for any release-readiness claim on this tree.** Missing tools (wasm32 target, cargo-deny, cargo-audit, cargo-semver-checks) are environment blockers, not code failures; G9 is environmental-layout; G12 additionally requires a release tag (a publishing act, not taken). See OD-030. Phase D.4 reconciliation: the CLI E2E sub-evidence above supersedes the previous 44+1 copied-layout result; overall status is unchanged — G5/G8/G9/G11/G12 blockers and pending OD-030 remain. |
| **V-121 addendum (2026-12-10)** | **Superseding status for the row above; the original Dec-9 finding is retained unchanged.** In the prepared isolated environment (Rust 1.98.1, Fedora 45 / kernel 7.3.4-300.fc45), the OD-030 adopted gate set G1–G11 + G13–G17 passed in full (Phase D.22: G9 2441 passed / 7 skipped / 0 failed with coverage provenance verified; G11 7 warning-class findings, not failures). The Dec-9 blockers recorded above (missing wasm32 target / cargo-deny / cargo-audit / nextest layout) were environmental and are resolved by that environment, not by gate changes. G12 (semver) remains NOT RUN — a publishing prerequisite under OD-030 requiring a release tag baseline; no tag exists. Release declaration still requires an owner-authorized commit of the cumulative tree and re-verification on it (Phase D.24 prepared the candidate; PTY acceptance passed pre-commit on the current tree, 2026-12-10). See `docs/21-release-evidence.md` Phase D.23/D.24 reconciliation. |
| **V-122** | **`a_sandbox_refusal_leaves_the_task_cancellable` (CLI E2E) expects `approval-already-consumed` on re-approval after a sandbox refusal but the daemon returns `proposal-already-decided`; the suite is red in a correct binary layout.** | Reproduced identically before Phase C.2 (Phase C audit copied-layout run: 43 passed, 2 failed including this test) and after it (44 passed, 1 failed, 2026-12-09). The daemon checks task state (running, not waiting-for-user) before approval-consumption classification on this path, producing `proposal-already-decided` (`crates/orxnud-daemon/src/runtime.rs` approve path; test at `crates/orxnuctl/tests/cli_e2e.rs:3639`). Phase C.2 touched no approval-reason code; classification of which reason is contractually correct for this path is a Phase A semantics question recorded for the owner in OD-031, not changed in Phase D. | **VERIFIED — copied-layout; native layout NOT VERIFIED (environmental)** | 2026-12-09 | Copied-layout CLI E2E 2026-12-09: 44 passed, 1 failed, sole failure this test with left `proposal-already-decided` right `approval-already-consumed`. The corrected Phase C test `cancelling_a_completed_task_reports_not_cancelled_with_its_completed_state` passes standalone in the same layout.  Phase D.3 (owner-authorized under OD-031): the exact test-only correction was applied (`crates/orxnuctl/tests/cli_e2e.rs` step 3 now asserts error code -32041, reason `proposal-already-decided`, and the not-waiting-for-user detail); the corrected individual test passed and the complete copied-layout CLI E2E suite passed 45/45 (2026-12-09), with CLI library 147 passed and the daemon taxonomy test `phase_a_refusal_reasons_and_jsonrpc_wire_mapping_are_preserved` passing. Native-layout execution remains NOT VERIFIED: the individual test fails at daemon spawn (`spawn orxnud: Os { code: 2, kind: NotFound }`) under cargo's build-out binary layout; the copied-layout pass does not claim native execution and the layout issue is not fixed. Runtime behaviour and refusal taxonomy were unchanged. | **release:** any change to approval refusal classification or to this E2E test | 2026-12-09 | **High visibility, low security impact:** behaviour is fail-closed either way (refusal, nothing executed); the failure is expectation drift between an approved Phase A taxonomy change and a stale E2E assertion. Must not be silently relabelled environmental. Diagnosis (Phase D.1, 2026-12-09): test-only stale expectation. After the sandbox refusal the task is `running` with its approval spent, so re-approval hits the task-state pre-check in `crates/orxnud-daemon/src/runtime.rs` (`approve_proposal`, `state != WaitingForUser` → Conflict `proposal-already-decided`) before the consumed-approval check (`approval-already-consumed`) is reachable; that precedence matches the approved Phase A/B taxonomy and the sibling assertion in the same test (step 2). Both candidate reasons refuse and execute nothing; no security regression is indicated. Proposed correction (not applied): assert `proposal-already-decided` with the not-waiting detail on this path, keeping `approval-already-consumed` for the waiting-task consumed case covered by daemon runtime tests. See OD-031. |

Recorded per operating rule 5: wrongness is worth recording, because it is how
this register improves.

---

## 2a. Amendments

### A-002 — the catch-up window's upper bound

**What ADR-0021 says:** the catch-up window is `(last_fired_at, now]` — closed at
the top, so an occurrence due exactly *now* fires.

**What the Phase 1 harness does:** `conformance::schedule::occurrences` takes a
window that is **open at both ends**, and pins that in `the_window_is_half_open`.

**Both are correct.** They are windows with different conventions, and the
conflict only appeared when Phase 2 built a scheduler on top: with the harness's
convention, a schedule created an hour before the pass produced **zero** fires,
because the occurrence at exactly `now` was excluded.

**Resolution:** the harness is the specification and was **not** modified. The
scheduler translates, passing `now_ms + 1` as the upper bound, which makes the
enumeration exactly `(last_fired, now]` at millisecond resolution. Two Phase 1
assertions pin the open-ended behaviour, which is the signature of a deliberate
convention rather than an oversight. Recorded here because a future change to
`occurrences` would silently break every catch-up path.

**Evidence:** `scheduler.rs::process_one` and its module documentation; the
regression test `a_due_occurrence_creates_exactly_one_task` fails without the
translation.

### A-003 — TP-7's child-process entry point is a per-binary requirement

**What the harness does:** `power_loss::spawn_victim` re-executes `current_exe()`
with `--exact victim_entry_point --ignored`.

**The problem:** Phase 2 added a *second* test binary that runs the suite, and it
had no such entry point. TP-7 reported *"victim 0 never signalled readiness"* — a
30-second timeout, not an error.

**Resolution:** each test binary that runs the suite exposes a three-line shim
calling `conformance::power_loss::victim_entry_point`. The victim itself still
lives once, in the library. The harness, its properties, and its assertions were
not touched. A test in `conformance_production.rs` asserts the Phase 1 fixture file
still defines its own, because the only symptom of a rename would be a timeout.

**Why this is an amendment and not a weakening:** the duplicated code is a shim,
not a property. No assertion changed; a second engine now passes the same suite.

### A-004 — `complete(Failed)` must requeue, or TP-11 passes vacuously

**The bug, found by writing the fixture before the tests:** marking a `Failed` task
terminal made *"within the retry budget"* mean *"no retry"*. A task that failed
once transiently was permanently dead, and TP-11 would have been satisfied by an
engine that never retried at all — the loop would break on `Claim::Empty` and find
the task in `Failed`, which TP-11 accepts.

**Resolution:** a `Failed` task whose budget remains returns to `pending` with a
`run_after_ms` set from an explicit `retry_delay_ms`, and only becomes
`dead_lettered` at the budget. TP-11 now exercises three real attempts and
dead-letters, which is the property ADR-0029 actually describes.

**Consequence for the scheduler/clock:** the retry delay is a *parameter*, not a
constant baked into the repository, because a fixed backoff would leave TP-11's
retry unclaimable without moving a clock the harness does not own. The conformance
path passes `Some(0)`; production passes `None`, which uses
`EngineLimits::retry_backoff_ms`.

### A-005 — an unexplained intermittent G9 failure, recorded because it is unexplained

**Observed:** 2026-10-10, during the S-17 design pass. A single `scripts/ci-gates.sh` run
reported `1 failed: G9` (the test gate). The test binaries were **unchanged** by that pass —
it touched `docs/09-decisions.md`, `docs/12` and the remediation plan only — so the failure is not
attributable to any edit in it.

**What is known.** Re-running `scripts/ci-gates.sh G9` in isolation gave
`1664 tests run: 1664 passed, 0 failed, 6 skipped`, and three further consecutive full gate
runs reported `all selected gates passed`. The failure was **not captured**: its test name,
failure message and exit status were not recorded at the time, because the output was
filtered to the summary line. **It therefore cannot be diagnosed from what was kept.**

**Why it is recorded rather than dismissed.** Three green runs afterwards are evidence that it
did not recur *in those three runs*. They are not evidence that it was harmless, and the
difference matters: an intermittent red gate is a gate whose colour does not mean what it
appears to mean. The honest position is that one unexplained failure exists in the record, its
cause is unknown, and no attempt was made to attribute it to V-68's known load-sensitive
flakiness — V-68 records a *different, named* test and understanding it, whereas this failure
has no identity at all. Claiming it is "probably V-68" would be a guess recorded as a finding,
which this register does not do.

**The lesson, which is the actionable part.** The failure was filtered out of the log by a
`grep` that kept only the summary. That is the whole mechanism by which a real signal was
discarded: the run was being read for its verdict, not for its evidence. **Next time, capture
`FAIL` lines before filtering.** Any future occurrence should record the test name, the
assertion, and whether it reproduces in isolation.

**Milestone:** before a future intermittent is treated as a known-bad gate, or before this is
closed as unreproducible, produce a reproduction. **Status: OPEN, undiagnosed.**

### A-001 — `orxnud-domain`'s dependency list

**What the contract said:** `serde` and `thiserror` only.

**What the implementation needs:** `serde_json` and `zeroize` as well.

**Why the deviation is correct rather than a shortcut:**

- `serde_json` because `ActionRequest.params`, `CapabilityInvocation.params`, and
  `Proposal`'s field values are `serde_json::Value`. They were `Value` from the
  first line of the implementation. Using a second untyped value type — `toml::Value`,
  a hand-rolled enum — would have meant a lossy conversion at every boundary, and
  `serde_json::Value` is the vocabulary `orxnud-protocol` already speaks.
- `zeroize` because `SecretLookup::Found` must wipe a secret on drop. Without it a
  secret sits in a heap allocation until the allocator happens to reuse it, which
  on a long-running daemon is a long time.

**Both are still pure, portable, and dependency-light.** Neither can perform I/O,
spawn a runtime, or reach the OS, so the property the restriction exists to protect
— that `orxnud-domain` is a pure core — is intact. Gate G2 asserts it mechanically
by rejecting any of `tokio`, `rusqlite`, `keyring`, `clap`, `reqwest`, `walkdir`,
`notify`, `directories`, `uuid`, `croner`, `jiff`, or `blake3`.

**Status:** the contract text in docs-13 §3.1 should be amended to name these two.
Recorded here first so the discrepancy is not silent.

---

### A-008 — S-31: cross-process database ownership for the whole restore lifecycle

**F-26c REMAINS OPEN.** The cross-process evidence below is sound for the paths it tests, but
a follow-up review found a **real ownership bypass**: a database reachable through more than one
hard link gets a lock file per name, so a competitor opening the alias participates in nothing.
Until that is rejected, or the safety contract is explicitly narrowed and enforced, cross-process
ownership is **not fully proven** and the finding stays open.

**AMENDED 2026-10-21 (A-013): the bypass is now rejected.** Every live-database open refuses a
database whose inode has more than one name, through a filesystem-identity capability that
`orxnud-store` depends on as a trait in `orxnud-domain` and the platform layer implements. The
two-process and controlled-interleaving evidence in this row is **unchanged** and still passes.

**AMENDED 2026-10-21 (A-016): a second ownership bypass is closed — a symlink whose target did
not exist yet split the lease.** The key was derived from the *name* rather than the *target*,
so it changed when the database was created, and two processes could hold what they believed
was one lease. The key is now derived from the target, and is stable across the creation. See
A-016.
**F-26c nevertheless remains OPEN**, on the residual window and the platform-support grounds
recorded in its own row — the bypass being closed is not the same as the finding being closed.

**F-26 and F-26b also remain open.** All three are open; none is closed by this work.

**The race S-31 closes.** S-30's guard takes exclusive authority **instantaneously and in
one process**. Between its checkpoint and its copy, a second daemon could open and write the
database; a second process is not in this process's connection set, so its presence never
made our checkpoint report busy. The online backup API's destination lock covers the backup
operation, not the surrounding lifecycle.

**Mechanism, and why it fits.** A stable per-database lock file, `<db>.lock`, held with the
standard library's advisory file locking (`File::try_lock` for exclusive,
`try_lock_shared` for shared). **No new dependency**, and no MSRV change: the API stabilised
in Rust 1.89 and the workspace declares `rust-version = "1.98.1"`. SQLite's own locking is
deliberately *not* used for this — a transaction lock says "I am writing now", not "I am
restoring and nobody may open this for the next fifty milliseconds".

**Ownership semantics.** Ordinary opens take a **shared** lease held for the connection's
lifetime (a field on `Store`, `SqliteAuditJournal`, `SqliteApprovalLedger`, so it survives
`open()` returning). A restore takes an **exclusive** lease before the checkpoint and holds
it through the copy, the logical verification, and the outcome. Contention **fails fast** with
a typed `OwnershipError::Conflicted`; nothing waits.

**How migration recovery releases its own connection.** This required restructuring, and it
is the substantive change. `MigrationRunner` borrows a `&Connection` whose owning `Store`
holds a shared lease — and `flock` conflicts between open file descriptions **even within
one process**, so a restore from inside `migrate()` would deadlock against our own lease.
`migrate` therefore no longer restores: it returns `MigrationError::RecoveryRequired
{ source, snapshot }`, and `TaskService::open` drops the store (closing the connection and
releasing the lease) before calling `Backup::restore_coordinated`. `Store::into_parts`
returns the connection **and** its lease so the lease follows the connection when the store
is consumed by the engine.

**Lock identity.** `lock_path_for` resolves the configured path to the database it *names*:
the parent is canonicalised, and the final component is followed through its symlink chain
**even when the destination does not exist yet**, so the key is the same before and after
the database is created and the same as the key derived from the target's own path. Identity
is therefore absolute and stable rather than derived from the caller's string, and the
derivation **fails closed** — a path it cannot settle yields a refusal, never a fallback to
the caller's own text. (The earlier rule — canonicalise, and on failure canonicalise the
*parent* and join the file name — is what A-016 corrects.) The lock file is created with
`create(true)` and never unlinked or replaced, so two processes racing to create it end on
the same inode rather than on two lock files.

**Evidence.**

| Requirement | Result | Test |
|---|---|---|
| A — competing process excluded | **pass** | `a_competing_process_is_excluded_during_the_restore_lifecycle` |
| B — controlled checkpoint-to-restore interleaving | **pass** | `b_a_competitor_cannot_act_inside_the_checkpoint_to_restore_window` |
| C — every entry point participates | **pass** | `c_every_entry_point_participates_in_the_ownership_rule`, `c_task_service_open_refuses_through_its_own_opener` |
| D — no coordination bypass | **pass** | `d_restore_refuses_without_exclusive_ownership_and_recovers_when_free`, plus S-30's `restoring_from_outside_the_crate_does_not_compile` |
| Lock identity, shared/exclusive, path aliases, unusable lock path | **pass** | `ownership::tests::*` (4 tests) |

Both two-process tests use a **real restore paused inside the window** as the exclusive
holder, not a synthetic lock holder, so they exercise the same exclusive window production
uses.

**Mutation-checked.** Removing the lock from `acquire_exclusive` **and** from
`acquire_shared` each made both two-process tests **fail**; restoring the code made them
pass. Without this they could have been passing for an unrelated reason.

```
cargo test -p orxnud-store            307 + 7 + 3 + 3 + 1 + 3 + 3 passed, 0 failed, 2 ignored
cargo test -p orxnud-task             20 suites, 0 failed
cargo test --workspace                1734 passed, 0 failed, 7 ignored
cargo fmt --all --check               clean
cargo clippy --workspace --all-targets -- -D warnings   clean, exit 0
CI=deny ./scripts/ci-gates.sh         all selected gates passed (G12 skipped, no tag)
```

**Entry-point coverage is structural, not incidental.** `Store::open`, `open_and_migrate`,
`SqliteAuditJournal::open` and `SqliteApprovalLedger::open` are each asserted to refuse while
exclusive ownership is held, and each asserted to *work* once released — so the refusals are
about ownership rather than a broken database. `TaskService::open` is covered through the
opener it uses. No other file-backed open path exists in production: a sweep of every
`Connection::open`, `Store::open`, `open_and_migrate` and `open_in_memory` outside
`#[cfg(test)]` found the sites instrumented here plus the internal connections inside
`Backup` itself.

**Failures that cannot succeed.** An unusable lock path returns `OwnershipError::Unavailable`,
tested. Two exclusive requests conflict, tested. A restore attempted while another owner holds
the database returns a typed ownership refusal and leaves the data untouched, tested twice
(in-process and cross-process).

**Test-side seams, disclosed.** `Backup::restore_coordinated` is the public restore and
acquires ownership itself. `ownership::acquire_exclusive_for_tests` is `pub` so integration
tests can stand where a restore stands; it grants no capability a restore does not already
require. One environment-variable seam in `RestoreGuard::acquire` pauses the restore between
checkpoint and copy so Test B's interleaving is **deterministic** rather than a timing race;
it is outside any public API and has its own unit test.

**A-008 follow-up — review found three boundaries. Two were real defects and are fixed; one is
an open blocker and is NOT fixed.**

1. **Hard-linked aliases bypass ownership. REAL, and NOW FIXED (A-013, 2026-10-21).** The
   measurement and the reasoning below are what was true when it was written; the fix and what it
   does and does not establish are recorded in A-013 and in the F-26c row. Measured:
   `state.db` and `alias.db` are one inode (20445) but `lock_path_for` produces
   `state.db.lock` and `alias.db.lock` — **two locks for one database**, so a competitor
   opening the alias participates in nothing. Keying locks by inode does not fix it:
   `link(2)` permits a hard link in a different directory on the same filesystem, so an
   inode-keyed name would still need a parent directory and the two parents can differ. The
   correct fix is to **refuse** a database with more than one name, which needs the link count —
   and that is unreachable from `orxnud-store`: gate **G3** forbids a platform `cfg` outside
   `orxnud-platform-*`, and gate **G2**'s layering forbids `orxnud-store` from depending on a
   platform crate (it may depend only on `orxnud-domain`).
   `orxnud_platform_fs::hard_link_count` now exists, correctly placed and G3-compliant, but is
   **unreachable from the crate that takes the lease**. Resolving it needs a design decision —
   an ownership API moved to a platform crate, or a link count carried across the boundary.
   **Until then ownership is not alias-safe**, and this row does not claim otherwise.
   *(2026-10-21: the "until then" has arrived — see A-013. The residual TOCTOU window that
   ADR-0058 Decision 2 approved as named-but-not-closed is still named, not closed.)*

2. **The production restore seam was reachable. REAL, and FIXED.** The first seam triggered on
   `ORXNUD_S31_RESTORE_WINDOW` alone and was gated on `#[cfg(not(test))]`, which means it was
   compiled **into** a production binary: any ambient variable could pause a real restore for
   sixty seconds. A second attempt gated it on an inherited descriptor; it was better but needed
   `pre_exec`, which is `unsafe` and so barred by gate **G4**, and its negative test read the
   ambient `/dev/fd/9` so it passed alone and failed in the full suite. **All of it is gone.**
   `grep` over the library source finds no seam. Test B now works by taking the exclusive lease
   through `acquire_exclusive_for_tests` and restoring under it via
   `Backup::restore_with_lease_for_tests`, which demands an exclusive lease — exactly what the
   restore already demands — so it grants no capability production does not have.

3. **Two ordinary daemons must both be able to run. CONFIRMED, not a defect.** The review asked
   whether the implementation had over-corrected into refusing concurrent opens. It has not:
   `ordinary_opens_share_rather_than_excluding_each_other` (in-process) and
   `c_two_processes_may_both_hold_the_database_open_normally` (two real processes) both assert
   that shared ownership **coexists**. The intended protocol holds exactly as specified:

   | Situation | Result |
   |---|---|
   | Two daemons open normally (shared) | **Both may open** — proven cross-process |
   | A restore holds exclusive | A competing open is **refused** — proven cross-process |
   | A restore starts while shared owners remain | The restore is **refused** — proven in-process |
   | Two processes attempt competing restores | **At most one** acquires exclusive — implied by the above and by the single-flight lock |

   The availability change is therefore **narrower than earlier reported**: only a *restore*
   excludes, never an ordinary open. A second daemon starts normally.

**Addendum — the three open decisions on the hard-link fix were approved (ADR-0058), and one
further portability fact was established by measurement.**

* *Detection is not elimination.* The distinction now governs acceptance and closure: a
  hard-link **detector** does not establish that the **bypass** is eliminated. The two-sided
  identity check observes a path before and after SQLite opened it; it does not prove that
  SQLite's connection refers to the inode those checks saw, because SQLite opens by filename
  through `sqlite3_open_v2` and rusqlite's API likewise takes paths. `SQLITE_OPEN_NOFOLLOW`
  rejects symlinks and is **not** a hard-link defence.
* **Decision 1 approved — refuse on unknown, with a portability consequence.** Verified
  against this toolchain's own `std` documentation (1.98.1): on Windows,
  `MetadataExt::number_of_links`, `file_index` and `volume_serial_number` are **nightly-only
  experimental** (`windows_by_handle #63010`). `identity` needs the latter two, so on stable
  Windows the capability was then unavailable *in full*, and the fail-closed rule required either
  native Win32 or **refusing every open on Windows**. A native Win32 path now exists (A-018), and
  **A-019 records the Windows runner that has since compiled and executed the focused suites**;
  the fail-closed requirement itself is unchanged.
* **Decision 2 approved — the residual window is not to be called closed.** Stronger enforcement
  (a custom VFS or equivalent) is to be *investigated*, with feasibility **and WAL interaction**
  evidenced, before any descriptor-backed opening is committed to. Nothing is proposed.
* **Decision 3 approved — S-31 remains implemented but NOT complete**, and S-30 is not declared
  fully closed. Documenting a narrower guarantee is not evidence that the stronger one holds.
* **The scripted identity-change test is scope-limited**, as recorded in ADR-0058: it proves a
  *detectable* change between observations is refused. It does not prove every replacement during
  SQLite's own open is impossible, and is not to be described as though it did.

**Feasibility evidence, gathered from the pinned dependencies (ADR-0058).** Read from
`rusqlite 0.40.2`, `libsqlite3-sys 0.38.2` and bundled **SQLite 3.53.2**, not from recollection:

* **VFS feasibility: technically viable in principle, not a drop-in fix.** `rusqlite 0.40.2`
  has no `vfs` module and no `vfs` feature, so registration means hand-building `sqlite3_vfs` and
  `sqlite3_io_methods` in raw FFI. A **delegating** VFS closes nothing — `unixOpen` takes a
  pathname and re-resolves it. A **binding** VFS must serve all **17** members including the four
  WAL shm methods.
* **Sidecar names are string-derived** — `zWal = sqlite3_mprintf("%s-wal", zMove)` — so the
  `/proc/self/fd/12` descriptor-path trick asks for `/proc/self/fd/12-wal`, which is not a valid
  sidecar. **An earlier claim here that this "breaks WAL for the VFS route" was over-generalised
  and is withdrawn:** `xOpen` receives every name SQLite opens, including derived sidecars, so a
  VFS can serve them. WAL is a cost on this route, not a blocker.
* **No portable public control reaches a native handle.** `SQLITE_FCNTL_FILE_POINTER` returns the
  `sqlite3_file`, `SQLITE_FCNTL_HAS_MOVED` is not a link-count check, and
  `SQLITE_FCNTL_WIN32_GET_HANDLE` is Windows-only — so `xOpen` is the only real enforcement point.
* **No ready-made Rust solution was found.** `sqlite-vfs` requires a `WalIndex` implementation
  (declared in a `wip` module) and ships `WalDisabled`; `rsqlite-vfs` defaults `iVersion` to 1 with
  the shm callbacks absent, and its own docs state raising the version alone does not implement
  them.
* **A much smaller route exists and was not previously considered.** SQLite's unix VFS
  **already** does this check: `verifyDbFile` runs unconditionally at open and close and
  `osFstat`s the **real descriptor**, warning `"multiple links to file"` when `st_nlink > 1`.
  It is stronger than a path-based pre/post check because there is no second name resolution.
  The only gap is that `sqlite3_log` **warns and continues**; enforcement means enabling
  rusqlite's `trace` feature and calling `config_log` before any connection exists, with the
  callback flagging rather than acting (it must not re-enter SQLite).
* **Its limits are recorded, not glossed:** `verifyDbFile` returns early on `UNIXFILE_NOLOCK` and
  covers **the main database only** — **WAL/SHM sidecars are not covered** — and it is
  process-global and non-atomic. It closes the measured database-file bypass; it does not close
  the multi-name WAL hazard.
* **A bounded Linux proof of concept was built and executed** (authorised as "the isolated Linux
  VFS proof only"), outside this repository at `/tmp/opencode/vfsproof`, pinning
  `libsqlite3-sys =0.38.2` so the bundled SQLite is the **3.53.2** under analysis — asserted by a
  test, not assumed. **11 proof tests plus a version test pass; 10 consecutive runs all green.**
  The gate delegates `xOpen` to the unix VFS, then `fstat`s the descriptor that resulted and
  refuses with `SQLITE_CANTOPEN` before returning; because the parent installs its own method
  table, WAL and locking remain SQLite's own code and **no `io_methods` trampolines were needed**.
  WAL/shm keep the exact names SQLite derives, the WAL grows and truncates around a checkpoint,
  rollback-journal mode still works, 4 concurrent writer processes yield exactly 12 rows, and a
  writer killed with `process::exit(9)` leaves state a later process recovers and checkpoints.
  **Control:** ungated, the hard-link alias opens and reads the same data — so the refusals are
  attributable to the gate and nothing else.
* **Finding that corrects the design's wording.** The link count belongs to the **inode**, not
  the name: once an alias exists every path has `nlink == 2`, so enforcement is
  **all-or-nothing per inode** and the original legitimate name is refused too. A first draft of
  the test expected otherwise and was wrong. Safe, but it must present as a diagnostic rather
  than a bare "unable to open".
* **Finding: the checkpoint pragma's counters are advisory.** A `wal_checkpoint(TRUNCATE)` that
  demonstrably ran and truncated the WAL to 0 bytes returned `busy=0 log=0 ckpt=0`. Assert
  observable state instead.
* **A Shape A proof of concept was then built and executed** (authorised as "the isolated Shape A
  Linux VFS proof only"), same isolated crate, same SQLite **3.53.2**. The VFS performs `open(2)`
  itself and serves every method from a descriptor it owns, so the identity check and the open
  are one event and **no private `unixFile` layout is consulted** — asserted structurally, not
  merely documented. **26 tests pass (14 Shape A, 11 Shape B, 1 version); 12 consecutive full
  runs, zero failures.** Demonstrated: descriptor binding; refusal of a sidecar whose base path
  was replaced by a different inode (path continuity); refusal of an existing alias; **failure of
  the commit when a link appears after the open**; WAL sidecar names, rollback-journal mode,
  two-process agreement, 4 concurrent writers yielding exactly 12 rows, crash recovery and
  checkpointing; and refusal with no silent fall back.
* **Defects the multi-process tests caught** — recorded because each failed plausibly rather than
  loudly: `SQLITE_SHM_NLOCK` and `SQLITE_SHM_EXCLUSIVE` are the **same value (8)** and only
  `SQLITE_SHM_LOCK` discriminates them; mapping a shared region **past EOF raises SIGBUS**;
  EXCLUSIVE must take a **write** lock on the shared range; EXCLUSIVE must **release** the
  PENDING and RESERVED bytes or it starves other processes; and **`PENDING_BYTE` is the runtime
  global `sqlite3PendingByte`**, read here via `sqlite3_test_control(..., 0)` rather than
  hardcoded.
* **A stock-VFS patch was then built and executed** (authorised as "the isolated patched-SQLite
  experiment") against a patched copy of `libsqlite3-sys 0.38.2`, outside this repository.
  **92 lines, 35 additions, 9 deletions, four hunks**; applies cleanly with `patch -p1` and
  round-trips byte-identically. `verifyDbFile` returns a verdict instead of logging, `fillInUnixFile`
  refuses the open (releasing the inode reference under the unix mutex), and `unixSync` re-checks
  the link count on the commit path.
* **Measured differential — the result's whole value.** The hard-link refusal test **fails against
  stock SQLite 3.53.2** (stock opens the alias and only logs `multiple links to file`) and
  **passes against the patched build**. The refusal is attributable to the patch alone.
  **11 tests pass; 12 consecutive runs, zero failures.** Covered: refusal at open rather than first
  use; every name refused; no `-wal`/`-shm` created for a refused alias; a link appearing after the
  open failing the commit; WAL sidecars, `TRUNCATE` checkpointing, rollback-journal persistence,
  cross-process writer/reader agreement, 4 concurrent writers yielding exactly 12 rows, crash
  recovery, and 200 consecutive refusals leaving no leaked descriptor or inode reference.
* **New risk introduced, recorded rather than discovered:** refusing a commit when a link appears
  converts an integrity control into an **availability** hazard — anyone who can create a hard link
  can make every commit fail. Fail-closed, but a denial-of-service vector absent from stock SQLite
  that needs explicit assessment.
* **Still not established:** a maintained fork of SQLite (`deny.toml` `allow-git = []` fails G8 for
  a git-hosted fork; vendoring 9.5 MB in-tree or a deliberate `deny.toml` change is required);
  the patch must be re-applied on every SQLite upgrade, with the refusal test as its canary;
  **SQLite's own regression suite has not been run against this build** — now feasible and the most
  valuable remaining check; Linux/glibc/LP64 only; the non-participating-process residual is
  unchanged.
* **Neither proof closes S-31.** Shape A removes the post-open window and the private-layout
  dependency, but it is ~400 lines of unsafe FFI reimplementing SQLite's I/O, locking and
  WAL-index mapping — correctness **demonstrated, not established**. A non-participating process
  remains ungated; sidecar multi-name behaviour across ungated processes is untouched; link
  creation after the open is caught at sync but not prevented; `xSectorSize` is claimed rather
  than measured and `xFileControl` is minimal. Linux/glibc/LP64/3.53.2 only — no fuzzing, no
  SQLite regression suite, no stress run. **Nothing has been implemented in this repository.**

* **Follow-up validation, 2026-10-16** (evidence in
  `~/.local/share/opencode/sqlite-3.53.2-validation/run-20261016T090048Z-c1d13381/`, nothing copied
  into this repository). Canonical `version-3.53.2 @ ccc132c5`; the amalgamation it generates is
  byte-identical to the `sqlite3.c` `libsqlite3-sys 0.38.2` bundles. Candidate patch SHA-256
  `243ee4eaa53500472303a577e2f542a520ec1b936b87087e5abc0630f76128ef` (103 lines, +45/-13). A defect
  was found and corrected, not waived: the first candidate's link-count check also caught
  **directories**, whose link count is 2 or more by POSIX construction, breaking upstream
  `backup2-10`; restricting it to `S_ISREG(buf.st_mode)` restores the stock `disk I/O error` and
  keeps hard-link refusal. The earlier 92-line patch is **not** the candidate.
* **Upstream suite completed, not partial.** 1,188 `.test` files exist; 1,186 are test cases and
  `all.test` / `permutations.test` are harness drivers (zero `do_test` cases, both call
  `finish_test`, `all.test` standalone re-runs the suite). Both builds classified all 1,186
  **identically**: 1,171 PASS, 6 PASS without summary, 3 FAIL, 3 TIMEOUT, 3 INFRA, with **zero class
  divergences**. `memleak.test` remains INFRA-classified because `memleak_check` is absent from the
  3.53.2 tree, so the malloc/leak suite is **substitute evidence and not a completed run of that
  test**. `sysfault.test` ran 12 more passing cases on the patched build; the mechanism (an extra
  `osFstat` per sync lengthening the fault-injection loop) is source-grounded but **not directly
  syscall-counted**, as `strace` was unavailable.
* **Post-open hard-link behaviour is journal-mode dependent, over five consistent iterations per
  cell.** In **DELETE** mode the patched build **refused the commit** and the marker did not persist.
  In **WAL** mode it **allowed the commit**, so the transaction became durable in the WAL, and
  refused the **checkpoint** with a disk I/O error; removing the link made the retry succeed.
  Open-time refusal applies in **both** modes. Durability was established by closing, unlinking and
  **reopening**, not by trusting the error; integrity was `ok` throughout, with no descriptor leak
  across 300 refusals.
* **Not claimed.** Commit-time enforcement is **not** universal — it does not fire in WAL mode. The
  database is **not** protected against every non-participating process. Availability is
  **unresolved** and differs by mode. Verification is Linux/glibc/LP64 only. **No SQLite patch has
  been integrated into OpenRayNux**; Shape A and Shape B remain prototypes and this patch remains a
  research candidate requiring a deliberate production-design and availability decision.

**Windows — historical disposition, decided 2026-10-14 and superseded in source by A-018: fail
closed, defer native.** At that time stable Windows supplied neither `name_count` nor `identity`,
so Decision 1 meant **every open was refused on Windows** until a native
`GetFileInformationByHandle` path existed. That was recorded as a support decision, not an
omission. A native `CreateFileW`/`GetFileInformationByHandleEx` path and the
`SQLITE_FCNTL_WIN32_GET_HANDLE` main-handle check now exist, and **A-019 records the Windows
runner that has since compiled and executed the focused suites**. The integration is verified for
the scope those suites exercise and no further: unsupported filesystems still refuse through
`Unknown`; `CreateFileW` long-path behavior is unvalidated because no `\\?\` prefix is used; the
sidecar alias family is still unexecuted on Windows; and F-26c remains OPEN.

**Limitations, stated rather than smoothed over.**
* **Advisory locks coordinate only participants that follow the protocol.** A process opening
  the database by some other route participates in nothing. Every application-managed open is
  instrumented, which is what makes the claim hold here — and it is a property of this
  codebase, not of the filesystem.
* **Filesystem support is unverified.** The behaviour is measured on this host's local
  filesystem. Network filesystems may implement advisory locking weakly or not at all, and no
  evidence is claimed for them. A silently non-locking filesystem would reintroduce the
  exact gap S-31 closes, and detecting that would need a runtime probe this change does not
  contain.
* **Linux only.** The locking call is cross-platform in `std`, but only Linux was exercised.
  Windows was not tested and no claim is made for it.
* **Hard links are not detected** — see the follow-up above. This is the most significant
  remaining limitation: it is a real ownership bypass, it is measured, and it is unresolved
  for the gate reasons given.
* **Only a *restore* excludes.** Two ordinary daemons both run (proven cross-process); a
  restore refuses rather than waiting, and is refused while any shared owner remains.
* **S-30's residual gap is unchanged by this work**: if a stale log is present when `acquire`
  runs, the checkpoint folds it into the main file before the copy overwrites it, so a
  *failed* restore leaves post-snapshot data absorbed rather than discarded. It fails closed
  rather than reporting success, which is the required behaviour, but it is not a clean
  rollback.

### A-009 — S-11 (D-S11-a, D-S11-b): the trust-me migration APIs are gone, and the one remaining unprotected path is refused in production source

**F-26 remains OPEN. F-26b and F-26c remain OPEN. S-11 is NOT closed and S-29 remains blocked.**
This amendment records what was built and what was measured. It does **not** close the finding.

**What was removed, and why removal rather than restriction.**

`MigrationRunner::run(&self, snapshot_verified: bool)` took no snapshot and restored nothing. It
refused only when the boolean was `false`, so `run(true)` — which both production callers in
`security_state.rs` passed — applied every migration unprotected. Its one real behaviour was the
refusal, and a refusal that a caller can talk its way out of is a claim rather than a mechanism.

The boolean is gone rather than hidden. `run` is replaced by `migrate_ephemeral()`, which has no
parameter, and `MigrationError::NoSnapshot` is deleted with it: a variant named for a refusal
that can no longer happen would advertise a guarantee the type no longer has, which is the
failure this register exists to prevent. `migrate(db_path)` and `open_and_migrate(path)` lost
their booleans too. `SqliteAuditJournal::open_in_memory` is now `#[cfg(test)]` rather than a
public function documented as "tests only", for the same reason — a public constructor that can
only be misused is the same shape as the flag.

**Enforcement is a source check, and why it has to be.** Gate **G16**
(`scripts/gate_policy.py g16`, wired into `scripts/ci-gates.sh` and therefore into CI) reads
every crate's production source — comments and string literals blanked, `#[cfg(test)]` regions
stripped, using `scripts/rustscan.py`'s own rules — and fails if `migrate_ephemeral` is reached
outside two declared exemptions, each counted so that any addition fails the gate. No
behavioural test can do this: both paths end in the same migrations and the same `schema_meta`,
so a test that ran the wrong one would see the same database. It also fails on **drift** — if
`migrate_ephemeral` is renamed away, or `run(bool)` returns, the gate refuses rather than
passing vacuously. G13 drives it against 16 injected cases in both directions, including the
wrappings an ordinary refactor produces (a bare import, a free-function wrapper,
`#[cfg(any(test, unix))]`, `examples/`, `benches/`).

**Two latent defects in `Backup::take`, exposed by building this.**

Making the production path actually snapshot made two concurrency bugs reachable that were
previously merely present, because nothing had ever taken two snapshots of one database at once:

* *Non-atomic publication.* `take` deleted the canonical snapshot path and wrote the copy into
  it in place, so a second `take` removed the first one's file mid-write and the first then
  verified a half-written snapshot. `take` now builds at a unique staging name and renames into
  place, so the canonical path only ever names a snapshot that was built **and verified in
  full** — a restore, or the next `migrate` deciding whether to reuse a snapshot, cannot arrive
  mid-write. Measured: `the_canonical_snapshot_path_never_names_a_half_written_database` fails
  with the in-place write and passes with staging plus rename.
* *Verification read after the copy.* `verify_against_source` decided whether an empty snapshot
  was legitimate by asking the **live** source. Asked after the copy, that describes a database
  another thread may have migrated in between, so a faithful copy of an unmigrated database was
  refused with "has no `schema_meta` table". Observed directly: **eight concurrent opens of one
  fresh database failed seven of the time.** The emptiness answer is now a **required parameter**
  the caller must read before the copy, so an ordering mistake is a visible edit to a documented
  parameter rather than a silent re-read.

**Measured after the change.** `security_state::tests::concurrent_opens_of_{one,both}` — the
tests that found the bug — pass 8 runs of 8. Two pre-existing tests that had been passing on
the unprotected path were failing during the change and are now the evidence for the fix.

**Read-ordering: the deterministic gap is closed (A-010).** The mutation that re-derives the
emptiness flag from the live source at verification time — M6 — was left uncaught by this suite
and is now caught **deterministically**. `Backup::on_after_copy` and `Backup::on_before_publish`
are two `#[cfg(test)]`, thread-local, one-shot seams placed on the two boundaries the
staging-and-rename design introduces.
`a_snapshot_taken_from_an_unmigrated_source_verifies_even_if_that_source_is_migrated_after_the_copy`
installs a hook that migrates the source **from a second connection between the copy and the
verification** — the exact interleaving that made eight concurrent opens fail seven times — and
requires the snapshot to verify anyway, because the flag it was verified against was captured for
that snapshot. Measured: with the re-read restored, **3 of 3 runs fail**; with the correct
implementation, **3 of 3 pass**, and the whole `orxnud-store` suite is 326/327 with the mutant
against 327/327 without it. The probabilistic concurrent-open tests are no longer the only line
of defence. The seams are absent from the production rlib (verified by symbol table), are
`#[cfg(test)]` at every declaration, are thread-local so they cannot cross between parallel
tests, and add no public API.

**Two further defects found in `Backup::take` while hardening it (A-010), both fixed.**

* **A false premise, and a destructive fallback built on it.** `publish` carried a Windows
  `remove_file`-then-rename retry on the stated premise that `std::fs::rename` does not replace
  an existing file there. Verified against this toolchain's own `std::fs::rename` documentation
  (1.98.1): *"replacing the original file if `to` already exists"*, implemented on Windows as
  `MoveFileExW` with a fallback to `SetFileInformationByHandle`. The premise is false, and the
  fallback had a failure mode the direct rename does not: if the retry failed, the snapshot that
  may be the only good copy of the database had already been deleted. The fallback is deleted,
  not repaired. `a_failed_publication_leaves_the_existing_snapshot_in_place` fails if it is
  restored (mutation M9).
* **The staging file leaked on publication failure.** `take` cleaned up around the copy and
  verification and then used `?` on the publication, so a failed rename left a verified,
  never-published snapshot beside the database under a name no reader looks at — one per failed
  publication, reclaimed by nothing, because a later `take` only removes the staging name it
  generated itself. `a_failed_publication_removes_the_staging_file_it_never_published` covers it
  (mutation M10), and `publish` being reduced to a silent copy is caught too (M11).

**Measured, not assumed: the sidecar cleanup does not break a concurrent reader.**
`discard_failed_initialisation` removes `-wal` and `-shm`, and S-30's criterion 4(b) measured that
removing a memory-mapped `-shm` gives the affected connection `disk I/O error`. S-31 *shared*
ownership deliberately lets a second process hold the database, so a failed first initialisation
can run its cleanup while another connection is reading. Both callers drop their own connection
and lease first, and
`discarding_a_failed_initialisation_while_another_connection_has_it_open` measures the two cases
— an independent idle connection, and one holding a **live read transaction** across the
cleanup. **Both survive, with the sidecars confirmed deleted** (the test asserts the deletion
happened, because an earlier version of this file's sidecar test passed while the code it claimed
to cover was deleted). This is an in-process measurement on Linux; it does **not** extend to a
separate process with its own mappings, and is not offered as if it did.

**Not verified, stated plainly.**

* **The Windows runtime behaviour of `Backup::publish` was not executed.** The replace-existing
  property is asserted from the `std` documentation, not measured on Windows, and
  `publication_replaces_an_existing_destination_with_the_new_snapshot` is written so it will
  assert it wherever `orxnud-store`'s lib tests run. **No current CI lane runs them there**:
  `windows-portability` excludes `orxnud-store` with a stated reason (bundled SQLite built by
  `cl.exe`; the MSVC target has no working linker on a bare runner, which is why `windows-check`
  is check-only), and this host cannot even build it — `cc-rs: failed to find tool "lib.exe"`.
  Adding a step that cannot be run or verified locally would put a red lane into CI for reasons
  unrelated to this work, so none was added.
* No Tier-1 sandbox behaviour is claimed, and the hosted runner still cannot produce it.
* F-26b/F-26c, ADR-0058, and S-11's wider specification are untouched by this.

**Evidence.** Gate G16 green; G13 **90 of 90** self-tests (16 of them G16's); G15 green after
fixing three intra-doc links to the removed items, which it caught. `cargo clippy --workspace
--all-targets -- -D warnings` clean, `cargo fmt --all --check` clean, `cargo test --workspace`
**1759 passed, 0 failed, 7 ignored**, and `ci-gates.sh` all 16 gates pass with G12 skipped for
want of a release tag.

### A-010 — WP-2 hardening: the read-ordering gap closed deterministically, and two more `Backup::take` defects found

**F-26, F-26b and F-26c remain OPEN. S-11 is NOT closed.** A-010 records verification hardening
inside WP-2. It changes no guarantee's status; it changes what is *proven* about two of them.

**What A-009 left open, and what closed it.** A-009 reported M6 — the mutation that re-derives the
snapshot's emptiness answer from the live source at verification time, rather than using the
answer captured for that snapshot — as **uncaught**, with the only coverage being the two
probabilistic concurrent-open tests (3 of 8 runs failing with the mutant). That was an accurate
report of a genuine weakness in the evidence, and it is now closed.

The fix is two `#[cfg(test)]`, thread-local, one-shot seams on the boundaries the
staging-and-rename design introduces: one between the copy and the verification, one between the
verification and the publication. The first lets a test migrate the source **from a second
connection** at exactly the moment that distinguishes a verifier using what it captured from
one re-reading live state. Measured, not argued:

| Implementation | Result |
|---|---|
| Correct (flag captured pre-copy) | 3 of 3 runs pass; `orxnud-store` 327/327 |
| M6 restored (flag re-read at verification) | **3 of 3 runs fail**; `orxnud-store` 326/327 |

The failing test is
`backup::tests::a_snapshot_taken_from_an_unmigrated_source_verifies_even_if_that_source_is_migrated_after_the_copy`.
A companion test asserts the seam fires exactly once and before publication, so a green run
cannot mean "the seam was never reached" — the same vacuity this file has already produced twice.

The seams are verified absent from production: every declaration is `#[cfg(test)]`, and the
symbols are not in the non-test `rlib`. They are thread-local so parallel tests cannot interfere,
they add no public API, and they grant no capability the production path lacks.

**Two more defects in `Backup::take`, found by tracing rather than by a failing test.**

1. `publish` carried a Windows `remove_file`-then-rename retry, premised on `std::fs::rename` not
   replacing an existing file on Windows. That premise is **false** — this toolchain's own
   `std::fs::rename` documentation (1.98.1) says it replaces, implemented as `MoveFileExW`. The
   fallback was not merely unnecessary but destructive: had the retry failed, the snapshot that
   may be the only good copy of the database would already have been deleted. Removed rather than
   repaired; mutation M9 confirms a test catches its return.
2. `take` cleaned up its staging file only around the copy and verification, then used `?` on the
   publication — so a failed rename leaked a verified, never-published snapshot per attempt, and
   nothing reclaimed them, because a later `take` removes only the staging name it generated
   itself. Mutations M10 (cleanup reverted) and M11 (`publish` reduced to a silent copy) both fail.

**A hypothesis tested and closed.** `discard_failed_initialisation` removes `-wal`/`-shm`, and
S-30 criterion 4(b) measured that removing a mapped `-shm` breaks the affected connection with
`disk I/O error`; S-31 shared ownership lets a second process hold the database, so the case is
reachable in principle. Measured: an independent idle connection **and** one holding a live read
transaction both survive, with the sidecars confirmed deleted. In-process, Linux, one host.

**Evidence.** `cargo fmt --all --check` clean. `cargo clippy --workspace --all-targets -D warnings`
clean. `cargo test -p orxnud-store --lib` 327 passed, 0 failed, 1 ignored. G16 green; G13 90/90.

**Still unproven, and unchanged by this amendment.**

* **No Windows runtime evidence.** `publication_replaces_an_existing_destination_with_the_new_snapshot`
  will assert the replace-existing property wherever `orxnud-store`'s lib tests run, but no CI lane
  runs them on Windows: `windows-portability` excludes `orxnud-store` for a stated reason (bundled
  SQLite via `cl.exe`; the MSVC target has no working linker on a bare runner, which is why
  `windows-check` is check-only), and this host cannot build it at all — `cc-rs: failed to find
  tool "lib.exe"`. No CI step was added, because a step that cannot be run or verified here would
  turn the lane red for reasons unrelated to this work.
* The in-process sidecar measurement does **not** extend to a separate process with its own
  mappings.
* **A residual enforcement gap: `MIGRATIONS` is public, so G16 does not cover every route to
  the schema.** `pub const MIGRATIONS: &[Migration]` exposes the raw SQL of every migration,
  because tests need it to stage a database at a chosen version. Production code can therefore
  execute that SQL directly — `conn.execute_batch(m.sql)` for each entry — and reach the schema
  without `migrate` or `migrate_ephemeral` at all. **G16 checks only for `migrate_ephemeral`,
  so that route is not policed by it.**
  This is blunter than the bypasses G16 does close: it would skip `schema_meta` bookkeeping and
  the per-migration `IMMEDIATE` transaction, and the schema-invariant tests
  (`the_schema_contains_exactly_the_declared_tables_and_nothing_more`, `migration_versions_are_unique_and_ascending`,
  `fresh_and_migrated_schemas_converge`) would fail if it were done. It is nonetheless a real
  hole, and it is recorded here rather than minimised.
  **It is not fixed.** Closing it means either narrowing `MIGRATIONS` to `pub(crate)` with a
  test-only accessor, or extending G16 to detect direct execution of migration SQL. Neither is
  a narrow correction, and both change a public API; the decision belongs to whoever owns
  S-11's remaining specification, not to this hardening pass.
  **What must not be claimed:** that all migration bypasses are impossible, or that the
  schema can only be changed through the snapshotting path.
* F-26b, F-26c and ADR-0058 are untouched; S-11's wider specification is not discharged by
  removing the trust-me APIs.

### A-011 — S-11 / F-26: the public schema-SQL route is closed; G16 now refuses production DDL

**F-26 remains OPEN. S-11 is NOT closed. F-26b and F-26c remain OPEN and are untouched by this
pass.** A-011 records what was implemented and, at greater length, what was **not** established.

**The premise that had to be corrected.** A-009 recorded a "residual enforcement gap:
`MIGRATIONS` is public", and proposed closing it by narrowing that constant **or** extending G16.
That framing was wrong. Narrowing `MIGRATIONS` alone would have closed nothing: **all 14**
`schema::MIGRATION_*` DDL constants were also `pub` and handed out the same SQL, and
`Store::conn()` publishes a live `rusqlite::Connection` whose `execute_batch` takes `&self`.
Three doors.

**Implemented and verified.**

* `MIGRATIONS`, `Migration`, and all **14** `schema::MIGRATION_*` constants are `pub(crate)`.
  The public rustdoc for `orxnud_store::schema` contains **zero** `MIGRATION_*` items.
* The cross-crate test need is served by a **function**, not by re-exporting SQL:
  `orxnud_store::test_support::stage_schema(conn, version)`, behind a new **`test-support`**
  feature enabled only from `orxnud-task`'s `[dev-dependencies]`. Re-exporting the strings behind
  the feature was rejected: it restores the accident route in any build that enables it.
  Resolver 3 keeps a dev-dependency's features out of a normal build.
* `orxnud-store/tests/test_support_feature_is_not_shipped.rs` — three checks: the feature is
  enabled only from `[dev-dependencies]`, it enables nothing, and `pub mod test_support` is behind
  a `cfg` gate. Without the third, a later `pub fn` could be added to the same module and the
  manifest checks would still pass.
* **Gate G16 extended** with `ddl_violations`: schema-changing DDL in production source is refused,
  alongside the existing `migrate_ephemeral` rule. Two exemptions, each stated: `schema.rs` (the
  DDL as *data*, consumed only by `migration.rs`) and `power_loss.rs` (the TP-7 crash victim
  creating its own scratch table, already an explicit exemption).

**Two defects only the negative controls found — both would otherwise have shipped.**

1. The first DDL rule used `rustscan.code_only`, which blanks string literals, and in Rust **DDL
   is a string literal**. The rule matched nothing and the first injected production
   `CREATE TABLE` **passed**. It now strips comments only.
2. A measurement taken with the mask semantics inverted reported "zero production DDL". Corrected:
   two files do contain it, and they are the two exemptions above. The earlier "zero" was wrong.

**Demonstrated.** Injected `CREATE TABLE` (`orxnud-store`) and `ALTER TABLE` (`orxnud-daemon`) are
rejected with the exact file and line; `DROP TABLE` and DDL held in a `const` are rejected; the
clean tree passes; line-comment prose and `#[cfg(test)]` DDL are correctly not violations.
G13 self-tests **95/95** (was 90). `cargo test --workspace` **1769 passed, 0 failed, 7 skipped**.
`CI=true ./scripts/ci-gates.sh` **all 16 gates pass**, G12 skipped for want of a release tag, G9
1766/1766 with 6 skipped and 2 leaky. **The attribution of those two to
`orxnud-platform-sandbox` is not established and is withdrawn:** the count has been observed to
fluctuate between one and two on an apparently unchanged tree, so the earlier attribution of
both to a single crate was an assumption. The annotation is tracked as unexplained; see the
A-012 row.

### F-26b — the restore lifecycle, recorded as it actually is (unchanged, still OPEN)

**This pass changed nothing here.** A trace of `crates/orxnud-store/src/backup.rs` establishes the
failure sequence precisely, and it is worse than "the checkpoint absorbs" — the absorption can
begin at **open**, before any statement of ours runs:

| # | Line | Operation |
|---|---|---|
| 1 | `backup.rs:927` | `ownership::acquire_exclusive(db_path)` — S-31 exclusive lease |
| 2 | `backup.rs:934` | `Connection::open(db_path)` — **SQLite may perform WAL recovery as part of opening** |
| 3 | `backup.rs:941` | `PRAGMA wal_checkpoint(TRUNCATE)` — folds further WAL content into the main file |
| 4 | `backup.rs:697`/`:708` | `Connection::open` + `run_to_completion` — the in-place copy, **after** 2 and 3 |
| 5 | `backup.rs:722` | `RestoreUnverified` if the logical comparison fails |

If the copy at step 4 then fails, post-snapshot data may **already have been absorbed** into the
live database at steps 2 and 3. Returning `RestoreUnverified` is fail-closed in the required sense —
the restore is not reported as successful, and nothing reads the database as restored — but it
does **not** establish clean logical rollback, and the database is left in a state that is
internally consistent and semantically wrong. That is the same class of outcome as the 2026-10-14
stale-WAL measurement, one step earlier in the lifecycle.

**F-26b remains OPEN.** The `RestoreGuard` and exclusive-ownership protections are preserved and
untouched. **AMENDED (A-012): the roll-forward protocol and the nine deterministic
failure/restart scenarios are now implemented and tested** -- see the A-012 row for the
scenario-by-scenario evidence. F-26b stays open because the *platform* requirement is
unmet: the protocol refuses to restore where directory durability cannot be established,
and Windows crash durability has no evidence. The table above is retained as the
pre-roll-forward record it is. **A-042 re-establishes the sequence against the current source,
states the recovery invariant, and designs the remaining Windows tests; it changes no code and
does not close this finding.**

### F-26c — the hard-link alias bypass is now rejected (partially closed)

**AMENDED 2026-10-21 (A-013). F-26c remains OPEN, but the specific bypass it named is now
rejected.** The distinction that governs this is the one ADR-0058 drew: *hard-link **detection**
implemented* is not *hard-link **bypass** eliminated*. What is closed is the bypass; what remains
open is the residual window and the platform support question, and both are stated below.

**The bypass, and what now rejects it.** A database reachable through more than one hard link got
one lock file per name, so a competitor opening the alias participated in nothing and could write
while a restore installed a staged image. Every **ordinary** live-database open is now refused
when the database's inode has more than one directory entry — **both** names, because the link
count is a property of the inode and not of the name. (The recovery path's own opens are a
bounded exception, accounted for below.) The refusal is typed
(`OwnershipError::AliasUnsafe { reason: AliasRefusal::MultipleNames { name_count } }`) and names
the count it observed, so an operator is told that a second name exists rather than left to
guess.

**Scope of "the bypass".** The bypass closed by this work is the **hard-link** alias of the
**main database**. Two *different* bypasses existed alongside it and were closed separately: a
symlink whose target did not exist yet splitting the lease (**A-016**), and a hard link to a
**sidecar** — the `-wal` or `-shm` — giving a second database the protected database's wal-index
and destroying its contents (**A-017**). The sentence above is not a claim that the ownership
family has no remaining members.

**Checked code paths.** The check is in `orxnud-store/src/alias.rs`, in two functions —
`alias::open_shared` and `alias::open_exclusive` — that take the lease, observe the path, open it,
observe the main-database handle (on Windows), and observe the path again. `Store::open`,
`SqliteAuditJournal::open`, `SqliteApprovalLedger::open`, `open_and_migrate` and the restore guard
all go through those two functions, so there is no **ordinary** route that can forget the check.
Gate **G17** was **not** weakened to accommodate this: the open happens in the same function as
the lease acquisition, which is the shape G17 already required of a legitimate file-backed open.

**What is NOT checked, stated precisely, because "every open is checked" would be false.**

* *Snapshot and staging files.* `Backup` opens the published snapshot and the staging file
  directly. They are not the database under ownership, so a second name for one of them does not
  bypass the ownership lease; and their integrity is covered by the staged-digest verification the
  restore already performs.
* *The recovery path's three live-database opens.* `recovery.rs` opens the live database at
  `install_staged` (`:702`), `finalize_log` (`:785`) and `live_digest` (`:842`), and **none of
  them is alias-checked**. This is a **deliberate, bounded exception**, and the reasoning is:
  these opens are made by the **restorer**, which holds the **exclusive** lease and therefore
  excludes every cooperating participant; the install is **in place**, so it preserves the inode
  and cannot split the two names apart; and the restore's logical verification is the existing
  control that catches a concurrent writer — it reports `RestoreUnverified` rather than a wrong
  success. It is also reachable only for a database that was **not** aliased when the restore
  started, because the restore path's own open (`alias::open_exclusive`) now refuses an aliased
  database before any intent is published. Adding the check here would make the recovery
  **refuse to complete** on an aliased database, leaving it half-restored until an operator
  removes the alias — less available, and no safer. The residual is recorded rather than closed.
* *The TP-7 crash verifier* (`orxnud-task/src/conformance/power_loss.rs`) opens the file a
  `SIGKILL`ed child was working on. It deliberately takes no lease — the point is to inspect what
  a dead owner left — and it reads rather than writes.

**What the check does not establish — the residual window.** On **Unix**, the two observations
are observations of a **path**. SQLite opens by filename (`sqlite3_open_v2` takes a path, and
rusqlite's opening APIs likewise take paths), no public API exposes the Unix connection's
descriptor, and `SQLITE_FCNTL_WIN32_GET_HANDLE` is a Windows VFS opcode. A path replaced and
replaced back inside the window is therefore **not** detected there. `SQLITE_OPEN_NOFOLLOW`
rejects symlinks and is not a hard-link defence. On **Windows**, that specific gap is closed for
the main database by **A-018**: the store asks the live connection for its native handle,
`SQLiteMainDatabase` carries the borrow without naming SQLite in the core, and the handle's
full 128-bit identity must equal the post-open path observation, and the pre-open observation
where one existed. The sidecars remain path observations on
every platform, and a hard link created **after** the handle observation is not detected.
ADR-0058 Decision 2 approved the narrower Unix guarantee rather than claiming it away, and the
guarantee is stated against the bypass: *a database reached through more than one name is
refused, and a file replaced during the open is detected unless it is replaced and restored
inside the window* on Unix, or unless it is created after the Windows handle check. A path
identity check is **not** verified connection identity on Unix, and this row does not claim it.

**Platforms actually verified.** Linux (this host), and — since **A-019** — a hosted Windows
runner, for the focused scope only. The store's alias-safety suite
(`crates/orxnud-store/tests/s31_alias_safety.rs`) creates a **real** hard link and asserts that
the **real** platform implementation refuses it; the platform adapter's own suite
(`orxnud-platform-fs`) asserts the link count and identity it reports. On the Windows runner
(`windows-2025`, run 39611931128) `s31_alias_safety` passed **14/14** and the Windows-only
`s31_windows_identity` passed **5/5**, and `orxnud-platform-fs`'s own unit tests passed **18/18**.
**What that covers is the runner's own local filesystem and the scenarios those suites
exercise**; it is not evidence for every Windows filesystem, for a network share, or for long
paths, and the sidecar-alias and lease-key suites (`s31_sidecar_alias`, `s31_lease_key`) compile
on Windows but are **not** selected for execution there.

**Windows — current status.** The 2026-10-14 disposition answered `Unknown` for every existing
file, because stable `MetadataExt::number_of_links`, `file_index` and `volume_serial_number` are
nightly-only (`windows_by_handle` #63010). **A-018 supersedes that consequence**: the platform
now opens the path with `CreateFileW`, queries `FILE_ID_INFO` and `FILE_STANDARD_INFO` through
`GetFileInformationByHandleEx`, and inspects the file behind SQLite's actual main-database handle
with `SQLITE_FCNTL_WIN32_GET_HANDLE`. The old `Unknown`-for-everything behaviour is gone, and
**A-019** records the run in which that path was compiled and executed on a real Windows runner.
No general Windows filesystem claim is made. `FileIdInfo` is not universal; a filesystem or
redirector that cannot supply it is `Unknown`, and the store refuses, which is the intended
fail-closed direction.

**Relation to the neighbouring findings — none of them closes.**

* **F-26b / S-30 remain OPEN.** The stale-`-wal` roll-forward protocol and the recovery-aware
  opening boundary are untouched by this work. What changed is one more thing that has to be true
  before a restore is safe: the database being restored must not be reachable through a second
  name. Closing a prerequisite is not closing its dependent.
* **S-11 remains OPEN.** Schema-changing migrations still require a verified recovery snapshot;
  this work neither supplies one nor verifies one.
* **S-31 remains implemented but NOT complete.** ADR-0058 Decision 3 requires S-31 to stay open
  while a known bypass **or an unaccepted residual window** remains. The bypass is closed; the
  residual window is named, not closed, and no explicit acceptance of the narrowed threat model
  has been recorded. S-31 therefore stays open.
* **F-26 remains OPEN** on its own terms (the six-entry-point requirement).

**The earlier feasibility record is retained below, because it is what the research established
and this work did not change it.** Against the shipped `libsqlite3-sys` 0.38.2 bindings,
`sqlite3_vfs`, `sqlite3_file`, `sqlite3_io_methods`, `sqlite3_vfs_register`, `xOpen` and
`xFullPathname` are all present, while `unixFile` — the private struct the 2026-10-14 proof cast at
a hardcoded offset — is **not** exposed. A gate implementing `io_methods` over POSIX could
therefore avoid the undocumented-layout dependency.

**That is feasibility, not safety.** No VFS has been integrated. Unsafe FFI and its audit;
file-descriptor binding across SQLite's actual open path; WAL and rollback-journal behaviour
including links created after a connection opens; a Windows implementation (now written outside
the VFS, see **A-018**, and exercised on a Windows runner by **A-019**) and the Windows runtime
evidence a *descriptor-backed* VFS would still need; upstream SQLite regression tests against an
unmodified baseline; maintenance cost for the pinned SQLite version and upgrades; the
availability/denial-of-service consequence of refusing a hard-linked database; and cross-process
and filesystem limitations. The VFS-specific items are still **unattempted and unmeasured**.

**F-26c remains OPEN.**

### A-013 — F-26c: the filesystem-identity capability, and the alias-safety refusal it enables

**F-26c remains OPEN (see its row for what is still open). F-26b, S-30, S-11, S-31 and F-26 are
untouched by this work and none of them closes.**

**The contract, in `orxnud-domain`.** `platform::FilesystemIdentity` is a trait, defined in the
portable core and implemented by the platform layer — the direction every other contract in that
module follows, and the only one that lets `orxnud-store` require the capability without naming an
operating system. It answers **one** observation: `observe(path) -> FileFacts`, where `FileFacts`
is `Absent` (the path does not exist), `Known { name_count, identity }` (the platform established
the facts), or `Unknown { platform }` (it could not). Three states rather than two, because the
ADR's own sketch — `Option<u64>` for the link count — cannot distinguish "the database does not
exist yet" from "the platform cannot say", and Decision 2 would then have refused every fresh
install. One observation rather than two, because two separate `stat` calls are two resolutions of
the same path and can describe two different files while looking like one answer.

**The implementation, in `orxnud-platform-fs`.** `OsIdentity` answers `Absent` for a path that
does not exist (portable: `ErrorKind::NotFound`), and on Unix answers the real `st_nlink`, `st_dev`
and `st_ino` from **one** `stat`. On every other platform it answered `Unknown` **at the time of
this amendment**; **A-018 supersedes that on Windows**, where the native
`CreateFileW`/`GetFileInformationByHandleEx` path now answers real facts. `hard_link_count` is
unchanged and still the single implementation of the link count.

**The enforcement, in `orxnud-store/src/alias.rs`.** `alias::open_shared` and
`alias::open_exclusive` are the only places an **ordinary** live database is opened in the crate.
Each takes the lease, observes the path, opens it, observes it again, and compares. The recovery
path's three live-database opens are a deliberate exception and are accounted for in the F-26c
row. The lease and the open are
**one operation on purpose**: "own the database, then open it" and "check it is safe to own, then
open it" are two properties that must hold for every open, and a caller that had to remember both
would eventually forget one. Gate **G17** was **not** changed to accommodate this — the open
happens in the same function as the lease acquisition, which is the shape G17 already required of a
legitimate file-backed open. (G17's *scanner* was repaired on 2026-10-21, for a defect that had
been hiding production code from it; see **A-014** below. The repair did not change this
arrangement.)

**The injection.** The capability is required: `Store::open`, `SqliteAuditJournal::open`,
`SqliteApprovalLedger::open`, `open_and_migrate`, `recover_from_snapshot`,
`Backup::restore_coordinated` and `TaskService::open` all take it as an argument, and there is no
default and no convenience constructor that omits it. The production implementation is
`orxnud_platform_fs::OsIdentity`, held by the daemon's composition root
(`Components::identity`) and passed down. `orxnud-store` gained **no production** dependency on a
platform crate: its only new production edge is `orxnud-domain` (the trait), and
`orxnud-platform-fs` is a development dependency for tests.

**The six planned cases, and where each one is.** ADR-0058's test plan has six rows: five new
tests, named exactly as the ADR names them, and one preservation requirement.

| # | Test | Source | Result |
|---|---|---|---|
| 1 | `an_ordinary_single_name_database_opens_normally` | `crates/orxnud-store/tests/s31_alias_safety.rs` | **pass** |
| 2 | `a_database_reachable_through_two_names_is_refused` | same | **pass** |
| 3 | `the_two_names_would_have_had_two_locks` | same | **pass** |
| 4 | `an_unknowable_filesystem_is_refused_not_assumed_safe` | same | **pass** |
| 5 | `a_file_replaced_during_the_open_is_detected` | same | **pass** |
| 6 | `a_competing_process_is_excluded_during_the_restore_lifecycle`, `b_a_competitor_cannot_act_inside_the_checkpoint_to_restore_window`, `c_two_processes_may_both_hold_the_database_open_normally` | `crates/orxnud-store/tests/s31_two_process.rs` | **pass, unchanged** |

Cases 1–3 use the **real** platform implementation against a **real** hard link, because a fake
would prove the store's logic and nothing about the implementation that ships. Cases 4 and 5 need
capabilities that cannot exist on a real filesystem — one that cannot answer, and one whose answer
changes between calls — so they use a local scripted capability. **Case 6 is the preserved set and
is the reason the two-process and controlled-interleaving evidence still stands**: the alias check
was added *around* the ownership protocol, not instead of it.

**Four cases beyond the plan, and why they exist.** The five planned tests do not distinguish
"refused before the open" from "refused after it", and do not cover every side of the two-sided
check. `a_database_aliased_when_the_open_begins_is_refused_before_it_is_opened`,
`a_second_name_that_appears_during_the_open_is_refused`,
`a_database_created_by_the_open_must_have_exactly_one_name` and
`an_unanswerable_platform_is_refused_on_either_side_of_the_open` close those gaps. They are
**additions, not plan entries**, and are named as such in the source.

**One case at the composition root.** `crates/orxnud-daemon/tests/alias_safety.rs` drives
`Daemon::attach_durable_security_state` — the daemon's own start-up path — against a real hard
link, and asserts the refusal reaches the daemon's error surface and leaves the daemon unstarted.
The store's suite proves the mechanism; this one proves the **composition root supplies the real
capability**, which the store's suite cannot.

**Mutation-checked.** Every check in the alias path was mutated and the suite re-run. **All were
caught**, and each by a test that fails for the right reason:

| Mutation | Caught by |
|---|---|
| pre-open link-count check removed | `a_database_aliased_when_the_open_begins_is_refused_before_it_is_opened` |
| post-open link-count check removed (present-file arm) | `a_second_name_that_appears_during_the_open_is_refused` |
| post-open link-count check removed (created-file arm) | `a_database_created_by_the_open_must_have_exactly_one_name` |
| "unknown" treated as "absent" before the open | `an_unanswerable_platform_is_refused_on_either_side_of_the_open` |
| "unknown" treated as safe after the open | `an_unanswerable_platform_is_refused_on_either_side_of_the_open` |
| identity comparison removed | `a_file_replaced_during_the_open_is_detected` |
| post-open check removed entirely | three tests |
| pre-open check removed entirely | four tests |
| the lease not taken before the open | `s31_entry_points.rs`: `c_task_service_open_refuses_through_its_own_opener`, `c_every_entry_point_participates_in_the_ownership_rule` |

The first attempt at this mutation battery **missed** two of them — removing the pre-open
link-count check was not caught, because with a real hard link the post-open check refuses too, and
the two are indistinguishable from the outcome. That is a property of the *tests*, not of the code,
and the two additional cases above were added because of it. The misses are recorded here rather
than quietly fixed.

**Commands and results, on this host (Linux).**

```
cargo fmt --all --check                                     clean
cargo clippy --workspace --all-targets -- -D warnings       clean, exit 0
cargo build --workspace --all-targets                        clean
git diff --check                                             clean
cargo nextest run --workspace --no-fail-fast                 1897 run, 1897 passed, 6 skipped, 2 leaky
cargo test -p orxnud-store --test s31_alias_safety          10 run, 10 passed, 0 failed
CI=true ./scripts/ci-gates.sh                                all gates pass (A-015 remediated G8/G11)
```

The **two leaky** tests are `orxnud-platform-sandbox::enforcement::a_repeated_kill_stays_deterministic`
and `orxnud-platform-sandbox::resources::cgroup_kill_terminates_a_member_that_forked_a_descendant`.
They are **not** related to this work and were not introduced by it.

**The two failing gates are pre-existing and are not this work.** **G8** fails on
`rustls-webpki 0.103.15` (RUSTSEC-2026-0382) and **G11** on `rustls-webpki 0.103.15`,
`zbus_names 4.3.4`, `zvariant 5.15.0` and `zvariant_derive 5.15.0` (RUSTSEC-2026-0382,
-0370, -0371, -0372). All four versions are pinned by **HEAD's** `Cargo.lock` and none was
changed here: this work's only `Cargo.lock` change is two added dependency *edges*
(`orxnud-platform-fs` as a dev-dependency of `orxnud-store` and `orxnud-task`), with no version
change to any package. **G12** is skipped for want of a release tag, as it is in every run.

**Tool versions.** `rustc 1.98.1`; `cargo-nextest 0.9.148` locally. The CI configuration pins
**0.9.146** (`.github/workflows/ci.yml`, `scripts/install-nextest-verified.sh`); the local run used
a newer patch release, so the nextest result above is from 0.9.148 and not from the pinned
version.

**What is not claimed.**

* **Not a Windows claim.** No Windows behaviour was tested, and none is claimed. At the time of
  A-013 the platform answered `Unknown` and every open of an existing database was refused — a
  support decision (ADR-0058, 2026-10-14), not an accident. **A-018 superseded that platform
  behaviour on Windows, and A-019 records the Windows runner that has since exercised the
  focused suites.** What this bullet established, and still establishes, is that A-013 itself
  measured nothing on Windows; the Windows evidence is A-019's, and it is scoped to what those
  suites exercise.
* **Not a claim that the connection is bound to the checked inode.** The observations are of a
  path. See the F-26c row.
* **Not a claim that S-31, S-30, S-11, F-26 or F-26b is closed.**
* **Not a release-readiness claim.** The F-26c finding itself remains open, and its residual
  TOCTOU window is named rather than closed. (The two dependency gates that were red at the time
  of this row — G8 and G11 — were remediated afterwards; see **A-015**.)

### A-014 — the scanner blind spot in G17, and the provenance of the G8/G11 failures

**This is a verification-infrastructure amendment. It changes no F-26c behaviour, closes no
finding, and narrows no threat model. F-26c, F-26b/S-30, S-11, S-31 and F-26 are all exactly as
they were.**

**The defect.** Gate **G17** requires that every production open of a file-backed SQLite database
be preceded by an ownership acquisition, so that a database with an outstanding restore intent is
never handed out usable. It finds those opens by scanning a *production view* of each source file:
comments removed, and test-only items blanked. G17 is a structural lease check, not the two-sided
alias check: `recovery.rs`'s three direct live-database opens take the exclusive lease through the
`_unchecked` helpers and are deliberate exceptions to `alias::open_shared`/`open_exclusive` (see
the F-26c row), not evidence that the connection-verification helper ran.

The view was built by finding the item an attribute applies to **by searching forwards for an item
keyword** (`fn`, `mod`, `impl`, `struct`, `enum`, `trait`, `const`, `static`). That silently
attributes an attribute to a **later, unrelated** item whenever the item it really applies to is
not one of those keywords — a `use` item, a macro invocation, or a statement — and then blanks
**that later item's body**.

The consequence was not cosmetic. In `crates/orxnud-store/src/backup.rs` the line
`#[cfg(test)] use std::cell::RefCell;` sits immediately above `impl Backup { ... }`. The keyword
search skipped the `use` item, found `impl`, and blanked the whole block. **608 lines of production
code, including every `Connection::open` in it, were absent from G17's input**, and G17 had never
inspected that file at all.

| | Before | After |
|---|---|---|
| `backup.rs` production-view lines | 470 | 1,052 |
| `backup.rs` production-view non-blank lines | 176 | 423 |
| **File-backed opens visible to G17 in `backup.rs`** | **0** | **6** |
| Production-view lines across all 112 production sources | 53,887 | 55,015 |

Four files changed at all: `backup.rs` (+582), `crates/orxnud-daemon/src/runtime.rs` (+377),
`crates/orxnud-store/src/recovery.rs` (+145), `crates/orxnud-store/src/ownership.rs` (+24).

**The correction** is `rustscan.attributed_item_span`: the item is found from the text that
*immediately follows* the attribute, and its extent is the matching `}` of the first `{` at depth 0
(for a body-bearing item) or the first `;` at depth 0 (for a `use`, a `let`, or a statement). A
`use` item's braces are a use tree, not a body, so a `use` ends at its `;` even though it contains
braces. Depth is tracked over `()`, `[]` and `{}`, and the lexer still excludes strings, raw
strings, character literals and comments, so a brace inside any of them cannot move a boundary.
Both places that encoded the defective rule — `rustscan.test_only_regions` and
`gate_policy.strip_cfg_test_fns` — now use that one helper.

**The six sites G17 now sees.** All six are in `backup.rs`, and **none of them is the live
database**: **three** open the published pre-migration snapshot
(`<db>.pre-migration.bak` — `backup.rs:592`, `:727`, `:753`), **one** opens the snapshot staging
file (`<db>.pre-migration.bak.staging-<pid>-<n>` — `backup.rs:412`), and **two** open the restore
staging file (`<db>.restore-staging` — `backup.rs:731`, `:759`). Three plus one plus two is the six
the gate reports, and each of the six is a distinct site with a distinct path expression.

**A correction to an earlier statement of this breakdown.** It was reported as three published
snapshot opens, **two** snapshot staging opens and two restore staging opens — which sums to seven,
not to the six the gate reports. The scanner's own output settles it: there is **one** snapshot
staging open (`backup.rs:412`, `dst_path`, inside `Backup::take_into`), because `Backup::take` writes
the snapshot to a single staging name and `Backup::staging_path` is called once. The correct
breakdown is 3 / 1 / 2. The count of *sites* was never in doubt; the split between the two kinds of
staging file was.

They are *copies* the crate creates
and verifies — by `integrity_check` plus `schema_meta`, and by the staged-digest comparison — and
they are neither under ownership nor subject to a restore intent. The live database's own open is
in `crates/orxnud-store/src/alias.rs`, lease-adjacent, and checked.

They are therefore accepted by a **per-site exemption**, keyed by (file, the path expression passed
to `open`), with a prose reason for each: `dst_path`, `path`, `&self.path`, `&staging`. The
exemption is deliberately **not** per-file: a file-level exemption would switch the rule off for
every open in that file, including a future open of the live database there. The live database's
path expression (`db_path`) is **not** among the exempted ones, so such an open in the same file is
still refused — and `gate-selftest.py` pins that in both directions.

**Regression tests.** `scripts/rustscan.py`'s own self-tests gained four cases for the item
attribution (a `use` item, a macro invocation, a statement, and nested braces), and
`scripts/gate-selftest.py` gained seven G17 cases: a production open after a `cfg(test)` macro
invocation, after a `cfg(test)` `use` item and after a `cfg(test)` statement must all still be
caught; a `cfg(test)` macro invocation's opens must still be excluded; an open of a derived file
must be accepted; and an open of the live database in the same file must still be refused.

**Negative controls — the tests fail when the defect is restored.** With the original
keyword-search rule reinstated, `rustscan.py`'s self-tests report **4 failures** and
`gate-selftest.py` reports **3 failures** (the `use`-item, the statement and the keyword-free
macro cases). With the correction in place: **all rustscan self-tests pass** and **all 131
boundary-gate self-tests pass**.

**G8 and G11 — investigated, not inferred.** The F-26c report recorded that these two gates fail
and concluded they were pre-existing because the `Cargo.lock` package set was unchanged. That
conclusion is *correct*, but it was an inference, and it is replaced here by a direct measurement.

* **What the gates check.** **G8** runs `cargo deny check licenses` and
  `cargo deny check bans sources advisories`; **G11** runs `cargo audit`. Both read `Cargo.lock`
  and `deny.toml`; neither reads the scanner.
* **The failure.** `cargo deny`: `rustls-webpki 0.103.15` — **RUSTSEC-2026-0382**
  ("Certificate verification may accept distrusted intermediates"), via `rustls v0.23.46` →
  `orxnuctl` (dev) / `orxnud-daemon` (dev) / `tokio-rustls`. `advisories FAILED, bans ok,
  sources ok`. `cargo audit`: the same vulnerability, plus three *allowed* unmaintained warnings —
  **RUSTSEC-2026-0370** (`zvariant`), **-0371** (`zbus_names`), **-0372** (`zvariant_derive`).
  Both exit 1.
* **The baseline.** An isolated copy of HEAD was made with `git archive HEAD` into
  `/tmp/opencode/head-baseline`, and **the same gate commands, the same tool versions
  (`cargo-deny 0.20.2`, `cargo-audit 0.22.2`) and the same advisory database
  (`~/.cargo/advisory-db`, fetched 2026-10-21)** were run there. **G8 fails identically
  (`exit 1`, the same RUSTSEC-2026-0382) and G11 fails identically (`exit 1`, the same advisory
  set).** A diff of the advisory blocks is empty apart from the file path and one extra
  reverse-dependency line.
* **That extra line, and where it comes from.** The current tree reaches `rustls` through one
  more path, `orxnuctl (dev) → rustls v0.23.46`. `rustls` was **not** a dependency of `orxnuctl`
  at HEAD; it was added to that crate's `[dev-dependencies]` by the **previous** session, for the
  CLI's synthetic-TLS provider, and it is **not** part of the F-26c work.
* **This task's own dependency edges, isolated.** A second isolated baseline was made with **only**
  the two dev-dependency edges this work added (`orxnud-platform-fs` as a dev-dependency of
  `orxnud-store` and of `orxnud-task`). `cargo deny` and `cargo audit` produce an **identical**
  advisory set and identical exit codes. `orxnud-platform-fs` was already in the graph, and the
  `Cargo.lock` package set is byte-identical to HEAD's (276 packages, no version changed).
* **Conclusion.** **Both failures existed at HEAD.** The current tree adds one more *path* to a
  package that was already fatally exposed, and **no new violation**. No advisory exception, licence
  change or lockfile regeneration was made here.
* **Superseded.** The advisory itself was **remediated** afterwards, by the lockfile-only bump to
  `rustls-webpki 0.103.16` recorded in **A-015**. The provenance analysis above is unchanged and
  is retained: it is the reason the bump was treated as a remediation rather than as a
  no-op, and it is why "the package was already at HEAD" was never an answer on its own.

**Status of the findings after this amendment.** Unchanged: **F-26c remains OPEN** (the residual
TOCTOU window and the remaining Windows limitations), **F-26b/S-30 remain OPEN**, **S-11 remains OPEN**,
**S-31 remains implemented but not complete**, and **F-26 remains OPEN**. Nothing here is a
release-readiness claim.

### A-015 — RUSTSEC-2026-0382 remediated: `rustls-webpki 0.103.15 -> 0.103.16`, and G8/G11 are clean

**This closes the `rustls-webpki` advisory and nothing else.** No F-26c behaviour changed, no
finding closed, no threat model narrowed: **F-26c remains OPEN** (residual TOCTOU window and the
remaining Windows limitations), **F-26b/S-30 remain OPEN**, **S-11 remains OPEN**, **S-31 remains implemented
but not complete**, and **F-26 remains OPEN**. The scanner correction and its regression tests are
untouched by this work.

**The advisory.** **RUSTSEC-2026-0382** / **CVE-2026-111943**, "Certificate verification may accept
distrusted intermediates", package `rustls-webpki`, category `crypto-failure`, reported and issued
2026-10-20. Patched ranges, read from the advisory itself (RustSec advisory database entry
`crates/rustls-webpki/RUSTSEC-2026-0382.md`, and the published advisory page): `>= 0.103.16,
< 0.104.0-alpha.1` and `>= 0.104.0-alpha.8`.

**The exposure.** Affected versions may accept certificate paths containing distrusted emSign
intermediate public keys when the configured trust anchors allow such paths; the private keys
corresponding to those intermediates are now known.

**Reverse dependency paths, before the update.** `rustls-webpki 0.103.15` was reached through
`rustls 0.23.46`, and through it:

| Parent | Kind | Through |
|---|---|---|
| `orxnud-daemon` | **production** | `rustls 0.23.46` directly |
| `orxnud-daemon` | **production** | `tokio-rustls 0.26.6` |
| `orxnud-daemon` | dev-dependency | `rustls 0.23.46` |
| `orxnuctl` | dev-dependency | `rustls 0.23.46` |

Exactly **one** resolved version of `rustls-webpki` existed anywhere in the workspace — there is no
second copy to leave behind. (`cargo tree -i rustls-webpki --edges normal,build,dev --workspace`.)

**The fix, and why nothing else had to change.** `rustls 0.23.46` declares
`rustls-webpki = { version = "0.103.14", features = ["alloc"], default-features = false }`. That is
a caret requirement — `>= 0.103.14, < 0.104.0` — so **0.103.16 is already inside the permitted
range** and no parent crate, direct manifest constraint or `Cargo.toml` edit was needed. The
resolution was a **lockfile-only** targeted update:

```
cargo update -p rustls-webpki --precise 0.103.16
```

**The exact lockfile delta — two lines, version and checksum:**

```
-name = "rustls-webpki"
-version = "0.103.15"
+version = "0.103.16"
-checksum = "f3c3cf1d8b1e7d4927e2d154c3fcb02979afb9939629c62cd9048d4f07b60ac2"
+checksum = "4443b1b6d39d7c663139942cc4558262562d2c84123bb6282ef177009ca8b281"
```

The new checksum matches the crates.io index entry for `rustls-webpki 0.103.16`, and the version is
**not yanked** in the index. The workspace package set is unchanged at 276 packages: exactly one
`(name, version)` pair changed (`rustls-webpki 0.103.15 -> 0.103.16`), **no** package was added or
removed, **no** other version moved, and **no** other checksum changed. `rustls`, `tokio-rustls` and
`rustls-pki-types` are all untouched.

**Evidence that every affected path now resolves to a patched version.** `cargo tree -i
rustls-webpki --edges normal,build,dev --workspace` after the update reports `rustls-webpki
v0.103.16` as the single version, with the same four parent paths as before. 0.103.16 is inside the
advisory's patched range `>= 0.103.16, < 0.104.0-alpha.1`. **Verified by inspection of the
resolved graph, not assumed from the intent of the command.**

**Reachability, assessed rather than assumed.** The advisory's precondition is that *the configured
trust anchors allow* paths containing the distrusted emSign intermediates. In this repository:

* The **production** client (`crates/orxnud-daemon/src/transport.rs:329`, `:345-347`) builds its
  root store from `rustls_native_certs::load_native_certs()` — the **host's** trust store. Whether
  that store contains such a path is a property of the host, which this repository does not
  control, so the precondition **cannot be ruled out from the source**.
* The **synthetic** HTTPS provider used by the CLI end-to-end suite
  (`crates/orxnuctl/tests/cli_e2e.rs:3155-3163`) builds an **empty** `RootCertStore` and adds only
  the test CA. The distrusted intermediates are not present, so the precondition **cannot hold**
  there.

The bump was made anyway, for the reason this register used for the four `rustls 0.23.45` advisories
above: the fix is a patch release inside an already-permitted range, it costs nothing, and "no
advisory is currently reachable" would be a statement about today's configuration rather than a
property that survives someone changing the provider's trust anchors.

**Gate evidence — G8 and G11 run separately.** Tools: `cargo-deny 0.20.2`, `cargo-audit 0.22.2`,
`rustc 1.98.1`.

| Gate | Command | Before | After |
|---|---|---|---|
| G8 (licences) | `cargo deny check licenses` | exit 0 | exit 0 — `licenses ok` |
| G8 (supply chain) | `cargo deny check bans sources advisories` | **exit 1** — `advisories FAILED, bans ok, sources ok`, RUSTSEC-2026-0382 | **exit 0** — `advisories ok, bans ok, sources ok`, zero error blocks |
| G11 | `cargo audit` | **exit 1** — 1 vulnerability + 3 allowed warnings | **exit 0** — 3 allowed warnings, no vulnerability |

**The advisory database changed during this validation, and the fact is recorded.** The before-state
was measured against advisory-db commit `e6f94f3760d5e6c54c1b05f204002263bc025524` (2026-10-20
19:07:46 UTC). The after-state was measured against commit
`4b587f00996ebe5c05a73eaef105ef241e876414` (2026-10-20 22:54:18 +0100), fetched 2026-10-21
12:15:14 +0530, 1348 advisories loaded. The two intervening commits (`8c254009`, `4b587f00`) both
classify the `webpki-roots` / `webpki-root-certs` compatibility wrapper, and
`git diff e6f94f3 4b587f00 -- crates/rustls-webpki/` is **empty**: the advisory this work acts on
did not change.

**The verdict change is attributable to the version bump, not to the database refresh.** Control: the
*current* advisory database was run against the *pre-update* `Cargo.lock` in an isolated copy of the
working tree (`/tmp/opencode/preupdate`, the tree as it stood before the update with the old
lockfile restored). It reported `rustls-webpki 0.103.15` / RUSTSEC-2026-0382 and **exited 1** with
1348 advisories loaded. Same database, old lockfile, failure; new lockfile, same database, pass.

**What was deliberately not done.** No advisory exception was added. `deny.toml` was not modified.
No gate behaviour was changed. `scripts/rustscan.py`, `scripts/gate_policy.py` and
`scripts/gate-selftest.py` were not touched. No direct dependency on `rustls-webpki` was added — the
resolver selects the patched version on its own, so a manifest entry would have been a workaround
for a constraint that does not exist. The three **unmaintained** warnings (`zvariant` 5.15.0 /
RUSTSEC-2026-0370, `zbus_names` 4.3.4 / -0371, `zvariant_derive` 5.15.0 / -0372) were **not** acted
on: they are allowed by policy (`unmaintained = "workspace"`) and silencing them would need a
separate impact and maintenance assessment of the `keyring`/`secret-service` subtree.

**Validation performed (2026-10-21).**

```
cargo update -p rustls-webpki --precise 0.103.16      exit 0 — two-line lockfile delta
cargo tree -i rustls-webpki --edges normal,build,dev  single version: 0.103.16
cargo deny check licenses                             exit 0
cargo deny check bans sources advisories              exit 0 — advisories ok, bans ok, sources ok
cargo audit                                           exit 0 — 3 allowed warnings, 0 vulnerabilities
cargo fmt --all --check                               exit 0
cargo clippy --workspace --all-targets -- -D warnings exit 0
cargo build --workspace --all-targets                 exit 0
cargo build -p orxnud-daemon --bin orxnud             exit 0 — daemon binary refreshed for the CLI suite
cargo test -p orxnud-daemon --test http_provider      24 passed, 0 failed
cargo test -p orxnud-daemon --test https_provider     11 passed, 0 failed
cargo test -p orxnud-daemon --test credential_hygiene 10 passed, 0 failed
cargo test -p orxnuctl --test cli_e2e                 42 passed, 0 failed
CI=true ./scripts/ci-gates.sh (nextest 0.9.146)       exit 0 — all selected gates passed (G12 skipped)
cargo nextest run --workspace                         1897 run, 1897 passed, 6 skipped
cargo test --workspace --all-targets                  exit 0, 0 failed
git diff --check                                       exit 0
```

The `orxnud` daemon binary was rebuilt before the CLI end-to-end suite, because that suite
refuses to run against a daemon binary older than the daemon's source.

**Not claimed.** No Windows validation was performed; this is a Linux host. The three unmaintained
warnings remain. The two "leaky" sandbox tests (`orxnud-platform-sandbox::enforcement::
a_repeated_kill_stays_deterministic` and `::resources::cgroup_kill_terminates_a_member_that_forked_a
_descendant`) are unrelated to this work and were not introduced by it. **No release-readiness is
claimed.**

### A-016 — the dangling-symlink ownership bypass: the lease key is now derived from the target, and is stable

**This closes one demonstrated S-31 ownership bypass and nothing else.** F-26c remains OPEN, and
so do F-26b/S-30, S-11, S-31 and F-26. The pathname-to-SQLite-connection race, the Windows
identity limitation and the sidecar questions are all untouched — see "What this does not
close" below.

**The failure.** The ownership lease is keyed by a path-derived lock file. The key was derived by
canonicalising the configured path and, when that failed, falling back to the canonicalised
**parent** plus the file name.

`canonicalize` fails when the final component does not exist — and a database that does not
exist yet is the *normal* state of a database about to be created. So the fallback decided the
key from the *name* rather than from the *target*, and therefore **changed when the database
was created**:

```text
state.db -> victim.db        (victim.db does not exist yet)

first process   canonicalize fails    ->  state.db.lock
(the open creates victim.db)
second process  canonicalize succeeds ->  victim.db.lock

=> TWO lock files for one database
```

**Why it mattered.** It is the same class of bypass as the hard-link alias ADR-0058 refuses: the
lease is keyed by name, so a second name reaches a second lock file, and a process holding it
participates in nothing. A restore's **exclusive** lease therefore did not exclude it. The
attacker capability is the same as for the hard-link alias — the ability to create a name in the
state directory — and the alias check did not catch it, because the symlink resolves to a
single-name file.

**The correction.** `lock_path_for` now resolves the database a configured path *names*, rather
than the name it was given:

* the **parent** is canonicalised, so `.`, `..` and symlinked parent directories are settled
  once;
* the **final component** is followed through its symlink chain **even when the destination
  does not exist**, so the key is the file the path will name once the database is there;
* a final component that is not a symlink keeps its name, whether or not it exists.

The derivation is now **fallible**, and it fails closed. `lock_path_for` returns
`Result<PathBuf, OwnershipError>`; the refusal is `OwnershipError::Unavailable` — the variant
that already meant "the ownership lock could not be established" — and it is raised for an
unresolvable parent, an unreadable symlink destination, a destination whose parent directory
does not exist, and a symlink loop. The old "last resort" branch, which fell back to the
caller's own string, **is gone**: a key derived from an unresolved path is not a stable
identity, and two processes would not meet on it.

One incidental repair came with it. The recovery-error mapper reported a path derived from an
**empty** path — a fabricated name that named nothing the caller could act on. It now reports
the path it was working on.

**What was tested.** Six new tests, in `crates/orxnud-store/tests/s31_lease_key.rs`:

| Test | Establishes | Result |
|---|---|---|
| `a_dangling_symlink_target_keeps_one_lease_key` | the exact reproduction: the key before the target exists, after it exists, and from the target's own path are **one** key | **pass** |
| `an_exclusive_lease_through_a_dangling_symlink_excludes_the_direct_target` | actual exclusion: with the exclusive lease held through the symlink, a competing open through the **direct target** is refused with `OwnershipError::Conflicted`, and succeeds once the lease is released | **pass** |
| `a_symlink_to_an_existing_database_shares_the_lease` | the pre-existing semantics are preserved: an alias of an existing database shares the lease, and the alias cannot bypass an exclusive lease | **pass** |
| `a_missing_database_in_an_existing_directory_keeps_one_lease_key` | the ordinary case the old fallback existed for: an absolute key, unchanged by the database's creation | **pass** |
| `an_unresolvable_database_path_is_refused_rather_than_guessed` | a symlink loop and a destination whose directory does not exist are **refused**, not guessed, and the refusal names the database | **pass** |
| `a_hard_linked_database_gets_two_lease_keys_and_is_refused` | the hard-link case is unchanged: two names keep two lease keys, which is why the alias check — and not the lease — is what refuses the alias | **pass** |

At the time of this amendment the existing S-31 suites were **unchanged and passing**:
`s31_entry_points.rs` (3 tests), `s31_two_process.rs` (4 tests), `s31_alias_safety.rs` (10 tests
then; A-018 later added four cases, for 14 now), and the `ownership` unit tests (352 in the
store's lib target, 0 failed).

**The negative control.** With the pre-fix algorithm reinstated as a temporary mutation — the
`canonicalize`-then-fallback rule, restored verbatim — **three of the six fail**:
`a_dangling_symlink_target_keeps_one_lease_key`,
`an_exclusive_lease_through_a_dangling_symlink_excludes_the_direct_target` and
`an_unresolvable_database_path_is_refused_rather_than_guessed`. The other three still pass,
which is the point: they assert semantics the fix must *preserve*, not semantics it introduces.
The mutation was reverted immediately and the restored file's SHA-256 verified against the
pre-mutation hash.

**The architectural boundary is unchanged.** The derivation lives in one place —
`ownership::lock_path_for` — and the only production consumers of it are
`acquire_shared_unchecked` and `acquire_exclusive_unchecked`, so no caller can derive a lock
path by another route. `alias.rs` does not compute lock paths at all, and no new algorithm was
added beside the old one. No new **production** dependency was added (the store's
`orxnud-platform-fs` edge is development-only), no `unsafe` was introduced, no SQLite mechanism
was touched, and gate **G17**'s view of the tree is unchanged: the same thirteen file-backed
opens, the same six per-site exemptions, and the same result.

**What this does NOT close.**

* **The pathname-to-SQLite-connection race was untouched at the time of this amendment.** The
  alias-safety check observed a *path* before and after `Connection::open`; it did not establish
  that SQLite's connection referred to the file those observations saw. A path changed and
  changed back inside the window was not detected, and ADR-0058 Decision 2's approved limitation
  stood. **A-018 closes this for the Windows main database** by inspecting the live connection's
  native handle; the Unix path and every sidecar remain path observations.
* **Windows identity was untouched at the time of this amendment.** The platform implementation
  answered `Unknown` on stable Windows, and every open of an existing database was refused.
  **A-018 supersedes this**: `GetFileInformationByHandleEx`, `SQLITE_FCNTL_WIN32_GET_HANDLE` and
  the native Windows identity path now exist. Runtime verification is still pending.
* **The sidecar questions were open when this row was written, and were closed afterwards.**
  A hard link to the `-wal` or `-shm` file was not detected, because SQLite's own
  `verifyDbFile` skips every file that is not the main database. See **A-017**.
* **The threat model is unchanged.** This removed one bypass; it did not narrow what an attacker
  may attempt.
* **No decision record was changed.** ADR-0058 describes S-31's mechanism as "a stable
  per-database lock file", which remains true and is now stable in a stronger sense. Its
  Decisions 1–4 are unaffected. **No ADR update is required by this correction**; the one place
  the old rule was written down — A-008's "Lock identity" paragraph — is corrected above.

### A-017 — F-26c: an aliased `-wal` or `-shm` is refused, and the restore path is protected

**This closes one demonstrated sidecar bypass and nothing else.** F-26c remains OPEN, and so do
F-26b/S-30, S-11, S-31 and F-26. At the time of A-017 the pathname-to-SQLite-connection race, the
Windows identity limitation and the WAL-content vector were all untouched. **A-018 afterwards
supersedes the Windows identity limitation and closes the main-database half of the pathname
race on Windows**; the sidecar race and the WAL-content vector remain.

**The reproduction.** The main database's link-count check does not cover the sidecars, and
cannot: a hard link to the live `-shm` gives a **second database** a valid wal-index. The two
databases then share one index over one log, and the demonstrated consequence is that the
protected database's contents disappear — while `PRAGMA integrity_check` still answers `ok`:

```text
hard link  state.db-shm -> evil.db-shm
open evil.db; write to it
-> state.db's rows are gone, and integrity_check says ok
```

The control without the alias preserved the contents. The same shape was reproduced for the
write-ahead log: the alias made the second database's write land in the **live** database's WAL
inode, though no content impact was demonstrated in that case.

**Why SQLite does not help.** From the bundled **3.53.2** amalgamation: `sqlite3.c:46962` sets
`noLock = eType!=SQLITE_OPEN_MAIN_DB;`, and `sqlite3.c:41836` is the first line of
`verifyDbFile` — `if( pFile->ctrlFlags & UNIXFILE_NOLOCK ) return;`. Every open that is not the
main database is NOLOCK, so SQLite's own hard-link, unlink and movement checks **never** reach the
WAL, the shared-memory index, the rollback journal or a temporary file.

**What was built.** `crates/orxnud-store/src/alias.rs` gained a `SidecarGuard` over the three
sidecar names SQLite derives from a database path — `-wal`, `-shm` and `-journal`. The guard uses
the **existing** domain contract (`FilesystemIdentity`, `FileFacts`) and the existing platform
implementation; no second identity API was introduced, no new **production** dependency was
added (the store's `orxnud-platform-fs` edge is development-only), and no `unsafe` was written.

**The lifecycle boundaries.** The guard is applied at three points, all of them in the production
opening path rather than in a helper:

| Boundary | What it does | Why there |
|---|---|---|
| **Before the lease** (`alias::open_shared`, `alias::open_exclusive`) | link count of every sidecar that exists | it precedes any roll-forward install the lease acquisition may perform, and it is where the demonstrated attack is caught — the alias exists before the second database is opened |
| **After the open and after WAL activation** (`Store::open`, `SqliteAuditJournal::open`, `SqliteApprovalLedger::open`) | link count again, of the sidecars that exist | SQLite materialises the sidecars when the journal mode is applied, so a check immediately after `Connection::open` would look at a directory that did not have them yet |
| **Before the restore's checkpoint** (`RestoreGuard::acquire_with`) | link count again | the restore checkpoints the live database, installs a staged image in place and removes the sidecars; an aliased sidecar must be refused before any of that |

The logic lives in **one** place — `SidecarGuard` — and every boundary calls it. No call site
implements its own metadata check.

**Unknown metadata fails closed.** A sidecar whose link count the platform cannot report is
**refused**, with the platform named. `FileFacts::Unknown` is never read as "one name". At the
time of A-017 the Windows adapter answered `Unknown` for every existing file, so the sidecar
guard refused there; **A-018 supersedes that** by making the native adapter answer real link
counts. A Windows filesystem whose `FileIdInfo`/`FileStandardInfo` query fails still answers
`Unknown` and is refused. The sidecar check remains a **path** observation on every platform, so
A-017's residual window is unchanged.

**A missing sidecar is not an error.** SQLite creates and removes the sidecars around a
connection's life, so a first open sees no sidecar at all and a later open may see a different
one. `FileFacts::Absent` is accepted, and only an *existing* sidecar is examined.

**The restore behaviour with an aliased sidecar.** The restore is refused **before** the
checkpoint, before anything is staged or installed, and before any sidecar is removed. The
protected database is left with its original content and its sidecars as they were, and it remains
readable and `PRAGMA integrity_check` still answers `ok`. The restore succeeds once the alias is
gone. The alias is caught by the **pre-lease** check, so the refusal happens before the exclusive
lease is taken and there is no ownership state to finalise; a refusal from the later
post-open check would drop the lease with the error, as every other failure on that path does.

**What is deliberately *not* checked, and why.** The sidecar's **identity** is not compared across
the two observations. **SQLite manages the sidecars' lifetimes**, not this crate: a hot
write-ahead log recovered at open time is checkpointed and the log is then deleted and recreated,
so the file at `state.db-wal` after an open is routinely a *different* file from the one there
before. Comparing the two refuses every crash recovery — the daemon's own
`a_crash_after_expiry_and_before_reapproval_still_recovers` is exactly that case, and it was caught
by the test suite while the check was in place. A recreation and an attack are not distinguishable
by identity alone, so identity is not used as a signal for the sidecars. The **link count** is,
and it is the one that catches the attack. The **main database's** identity continuity is
unaffected: that file is not recreated by SQLite, and its two-sided check still applies to it.

**What remains unprotected by this check.**

* **It is a path check.** The sidecar is observed by name, and nothing here proves which
  descriptor SQLite used. A sidecar relinked *inside* the window between the observation and
  SQLite's use of it is not detected — the same pathname race that applies to the main database.
* **The WAL-content vector.** The alias lets a second database's write land in the live
  write-ahead log's inode. No content impact was demonstrated, because the injected frames sat
  past the live database's own frame count and were discarded when the last connection closed; a
  crash that made them reachable was not reproduced.
* **The derived files.** The snapshot staging file and the restore staging file are opened
  directly and are in the rollback-journal mode a fresh file gets. They are not the database under
  ownership, and their integrity is covered by the staged-digest comparison.
* **The threat model is unchanged.** This removed one bypass; it did not narrow what an attacker
  may attempt. The attacker still needs the ability to create a hard link to the sidecar, which
  means the same user as the daemon, or write access to the sidecar itself.

**The tests.** `crates/orxnud-store/tests/s31_sidecar_alias.rs`, five tests:

| Test | Establishes | Result |
|---|---|---|
| `an_aliased_shm_sidecar_is_refused_by_the_store` | the reproduced attack: the aliased `-shm` is refused through the real `Store::open`, the refusal names the sidecar and the count, the protected rows survive, and the protected database's *own* aliased `-shm` is refused too | **pass** |
| `an_aliased_wal_sidecar_is_refused_by_the_store` | the same for the live `-wal` | **pass** |
| `the_restore_path_refuses_an_aliased_sidecar` | the real restore path (`Backup::take` / `restore_coordinated`) refuses before the checkpoint, leaves the database intact and `integrity_check` `ok`, and succeeds once the alias is gone | **pass** |
| `the_ordinary_wal_lifecycle_is_accepted` | the ordinary lifecycle — first open with no sidecar, write, checkpoint, close, reopen, write, reopen — is never reported as an alias | **pass** |
| `unknown_sidecar_metadata_fails_closed` | a capability that cannot answer for a sidecar is refused, naming the platform and the sidecar | **pass** |

**The negative control.** With the guard disabled — a temporary, reversible mutation, reverted
immediately and the restored file's SHA-256 verified — **four of the five fail**: the two alias
cases, the restore case and the unknown-metadata case. The lifecycle test still passes, because it
asserts the *absence* of false refusals.

**The architecture is unchanged.** `orxnud-store` still depends on the domain contract and has no
production dependency on `orxnud-platform-fs`; no platform-specific logic left the platform
crates; no `unsafe` was added; this sidecar pass added no production dependency and changed no
dependency version; gates **G2d**, **G3**, **G4**, **G16** and **G17** all pass; and **G17's**
per-site exemption list is untouched. The scanner's view of the changed files
was inspected: `alias.rs` is entirely visible to it (586 of 586 lines, and the two
lease-adjacent opens in it are seen), and the six snapshot and staging opens in `backup.rs` remain
visible and still exempt.

**Why F-26c remains OPEN.** The alias is refused at the open, but the refusal is a **path**
observation: it does not establish that SQLite's connection refers to the file that was observed.
The residual pathname-to-connection race is unchanged **at the time of A-012**, and the Windows
identity limitation is unchanged **at that time**; **A-018 later closes the Windows main-database
half and leaves the Unix half and the sidecars open**. ADR-0058 Decision 2's approved limitation
still stands. Closing F-26c needs the residual window closed or explicitly accepted, and neither
has happened.

### A-018 — F-26c: native Windows file identity and the actual SQLite main-database handle

**This removes the "Windows cannot answer" consequence and closes one half of the
pathname-to-connection gap. F-26c remains OPEN**, because the Unix main database is still
observed only by path, every sidecar is still observed only by path, a hard link created
after the handle observation is not detected, and the Windows runtime evidence was pending when
this amendment was written (**A-019** records the run that has since produced it, for the focused
scope only). F-26b/S-30, S-11, S-31 and F-26 are untouched.

**What was wrong.** The 2026-10-14 Windows disposition made Windows fail closed by answering
`Unknown` for every existing file: stable `std::fs::Metadata` exposes neither the link count
nor a stable file identifier (`windows_by_handle` #63010). That was safe and unusable. It
also left the pathname-to-connection race untouched on every platform: the two observations
are observations of a path, and `sqlite3_open_v2` takes a path, so a file swapped between
the pre-check and SQLite's own open was not seen.

**The identity representation, and why it changed shape.** `FileId` is now an enum:
`FileId::Unix { dev, ino }` for the POSIX pair and `FileId::Windows { volume_serial,
file_id: [u8; 16] }` for the native Windows identity. The Windows fields come from
`FILE_ID_INFO`, whose `FileId.Identifier` is **128 bits**. The full value is kept. It is not
truncated to a 64-bit `ino`, and it is not hashed, because either would turn an exact
"same file" comparison into a collision question. The two variants are not convertible, so
an identity observed on one platform cannot be mistaken for one observed on another.

**The native path observation, in `orxnud-platform-fs/src/windows.rs`.** `OsIdentity::observe`
now calls that module on Windows. It:

1. converts the path to NUL-terminated UTF-16 (refusing an interior NUL rather than letting
   `CreateFileW` silently observe a different path);
2. calls `CreateFileW` with `FILE_READ_ATTRIBUTES`, share modes read/write/delete,
   `OPEN_EXISTING`, `FILE_ATTRIBUTE_NORMAL | FILE_FLAG_BACKUP_SEMANTICS`;
3. queries that one handle with `GetFileInformationByHandleEx(FileIdInfo)` and
   `GetFileInformationByHandleEx(FileStandardInfo)`, so the identity and the link count are
   two facts about one resolution of the path;
4. closes the handle through an RAII wrapper before returning.

`ERROR_FILE_NOT_FOUND` and `ERROR_PATH_NOT_FOUND` are `FileFacts::Absent`. Every other
failure — access denied, an unsupported filesystem, a handle query that fails — is
`FileFacts::Unknown`, which the store refuses. No safe-looking default is substituted.

**The actual connection handle.** The portable contract gained
`FilesystemIdentity::observe_sqlite_main(SqliteMainDatabase<'_>) -> SqliteMainFacts`, with
three states: `NotApplicable` (the platform has no such API), `Known { name_count, identity }`,
and `Unknown { platform }`. `SqliteMainDatabase` is a borrowed `dyn Any` wrapper, so
`orxnud-domain` does not gain a `rusqlite` dependency or name an operating system. The
Windows implementation downcasts it to `rusqlite::Connection`, calls the unsafe
`Connection::handle()`, then
`sqlite3_file_control(db, "main", SQLITE_FCNTL_WIN32_GET_HANDLE, &mut handle)`. It requires
`SQLITE_OK` and a usable handle, queries that **borrowed** handle for the same two native
facts, and **never closes it** — the handle belongs to SQLite. An in-memory connection, a
failed file-control, or a handle query that fails is `Unknown`, not `NotApplicable`.

**The enforcement, in `orxnud-store/src/alias.rs`.** Immediately after
`rusqlite::Connection::open` and before any `PRAGMA` or WAL work, `open_shared` and
`open_exclusive` observe the main handle. They then take the post-open path observation and
compare all three:

* the handle's `name_count` must be exactly one;
* if the path existed before the open, the handle's identity must equal the pre-open identity;
* the handle's identity must equal the post-open identity always.

A failure is a typed `AliasRefusal`: `MainDatabaseUnknown { platform }`,
`MainDatabaseIdentityChanged`, or `MainDatabaseMultipleNames { name_count }`. None is
converted into an open. `NotApplicable` is the only accepted "no handle evidence" answer,
and it is returned only by platforms with no such API; Windows never returns it.

**The unsafe boundary.** `orxnud-platform-fs` changed from `#![forbid(unsafe_code)]` to
`#![deny(unsafe_code)]` with one local `#[allow(unsafe_code)]` module and `SAFETY` comments
on every block. That is the same arrangement `orxnud-platform-ipc` already uses for
`SO_PEERCRED`, and gate G4 already permits `unsafe` in `orxnud-platform-*`. No other crate
gained `unsafe`, no **production** dependency was added to `orxnud-store` (its
`orxnud-platform-fs` edge is development-only), and `orxnud-domain` still does not depend on a
platform crate or on SQLite. `windows-sys 0.61.2` and `rusqlite` are
target-specific dependencies of `orxnud-platform-fs`; the lockfile version of
`windows-sys` is the one already present.

**What was verified on this host, and what was not.** Linux only:

* `cargo test -p orxnud-platform-fs` — **16 passed, 0 failed, 0 ignored**.
* `cargo test -p orxnud-store` — **401 passed, 0 failed, 1 ignored** across the unit and
  integration targets, plus one ignored doc test. The focused suites were
  `s31_alias_safety` (14 passed, including four new main-handle cases) and
  `s31_sidecar_alias` (5 passed).
* `cargo clippy -p orxnud-domain -p orxnud-platform-fs -p orxnud-store --all-targets -- -D warnings`
  — clean.
* `RUSTDOCFLAGS="-D warnings" cargo doc -p orxnud-domain -p orxnud-platform-fs -p orxnud-store --no-deps`
  — clean.
* `cargo fmt --all --check` — clean.
* `scripts/gate_policy.py` `g2d`, `g3`, `g4`, `g17` — exit 0.

**Windows is not verified by any of that.** The Windows-only tests were not compiled or
run on this Linux host. `cargo check --target x86_64-pc-windows-msvc -p orxnud-domain`
succeeds, which proves the portable contract compiles for Windows. Compiling
`orxnud-platform-fs` for either Windows target on this host is **blocked by the missing C
toolchain**: `x86_64-pc-windows-msvc` fails in `cc-rs` with `failed to find tool "lib.exe"`,
and `x86_64-pc-windows-gnu` fails with `failed to find tool
"x86_64-w64-mingw32-gcc"`. Both failures occur in `cc-rs` before the Windows Rust implementation
is compiled. They are caused by the missing host C toolchain, and the attempt neither proves nor
disproves that the Windows Rust code compiles; source compilation remains unverified **on this
host**. The CI lane `windows-portability` runs `cargo test -p orxnud-store --test s31_alias_safety
--test s31_windows_identity` on `windows-2025`; it does **not** select `s31_sidecar_alias`. Its
existing `-p orxnud-platform-fs` step runs the native unit tests (`s31`-style integration tests
are under `tests/s31_windows_identity.rs`, which is `#![cfg(windows)]`). **Those results are no
longer pending: A-019 records the run that produced them** — the lane is green, the focused
suites pass, and the job completed in 3 minutes 18 seconds against its 20-minute timeout. That
last fact is the whole of the timeout claim: it shows the job fits inside the limit with the
bundled-SQLite build, and it is **not** evidence that 20 minutes suffices under heavy runner
load.

**Filesystems.** No general Windows filesystem claim is made. The tests require NTFS (or
another filesystem that supports hard links); if the scratch filesystem cannot create one,
the hard-link test fails with that reason instead of passing without measuring it.
`FileIdInfo` is not universal: a filesystem or network redirector that does not supply a
128-bit file id makes the observation `Unknown`, and the store refuses. That is the intended
fail-closed direction. A filesystem that reports a link count of zero or omits it also
refuses. This row does not claim that every Windows filesystem supports the check.

**Residual windows after this work.**

* **Unix main database.** No equivalent of `SQLITE_FCNTL_WIN32_GET_HANDLE` is used, so the
  Unix open still compares path observations only. `NotApplicable` names that state; it is
  not a pass and it is not a claim that the connection was verified.
* **Every sidecar, on every platform.** `-wal`, `-shm` and `-journal` remain path
  observations. The main handle says nothing about which sidecar SQLite opened.
* **A hard link created after the handle observation.** The link count is a snapshot. A
  second name created after that instant is not detected by this check.
* **Long paths.** `CreateFileW` is called without the extended `\\?\` prefix, so behavior beyond
  `MAX_PATH` has not been validated. A path that cannot be opened or queried is `Unknown`, and
  the store refuses.
* **Windows runtime evidence.** None on the authoring host; the CI lane has now produced it for
  the focused scope (**A-019**), and it is scoped to the runner's own filesystem and the
  scenarios those suites exercise.

**Why F-26c remains OPEN.** Windows is no longer refused by construction, and the main
database's connection identity is now checked on Windows — and, since **A-019**, exercised on a
Windows runner — but three of the four residual items above are live, and S-31 still awaits an
explicit acceptance of the narrowed threat model. The bypass this finding named remains closed; the
guarantee is still narrower than "detection".

### A-019 — the Windows lanes have run: the MSVC compile and the focused native-identity suites are green on a hosted Windows runner

**This is a verification amendment. It changes no behaviour, closes no finding, and narrows no
threat model. F-26c, F-26b/S-30, S-11, S-31 and F-26 are all exactly as they were, and all
remain OPEN.**

**The run.** GitHub Actions run **39611931128**, event `workflow_dispatch`, branch
`validation/windows-identity-2026-10-21`, commit
`6034d89d16e38e53ec76d4fed14295f75510560c`, runner image `windows-2025`. Everything below is taken
from that run's own job and step output.

**What the Windows jobs did.**

* **`windows-check` — success.** `cargo check --workspace --all-targets` for the MSVC host target
  completed with exit 0. Every workspace crate, and every test target in it, compiles for MSVC on
  a real Windows toolchain.
* **`windows-portability` — success**, with all three of its steps green:
  * *Portable-core and adapter tests* — the portable crates' unit and integration targets passed
    (`orxnuctl` 52, `cli_boundary` 6, `orxnud-config` 18, `orxnud-domain` 82, `orxnud-obs` 12,
    `orxnud-platform-fs` **18**, `orxnud-platform-notify` 9, `orxnud-protocol` 30, `compile_fail`
    1). `cli_e2e` reports **0 tests**: that suite is now `#![cfg(unix)]` (commit `811907a`),
    because it needs a real daemon over a Unix-domain socket and a pseudo-terminal.
  * *Filesystem identity and guarded database opening* — **this step executed; it was not
    skipped.** `cargo test -p orxnud-store --test s31_alias_safety --test s31_windows_identity`
    reported **`s31_alias_safety` 14 passed, 0 failed, 0 ignored** and **`s31_windows_identity` 5
    passed, 0 failed, 0 ignored**. The five are the native ones: a real store open validates the
    handle SQLite actually opened, a hard-linked database is refused, a main handle with two names
    is refused, a mismatched main-handle identity is refused, and an unverifiable main handle is
    refused.
  * *Sandbox platform-dispatch tests* — `cargo test -p orxnud-platform-sandbox --lib` reported
    **40 passed, 0 failed**.

**What this establishes, and only this.** The native Windows identity path in
`orxnud-platform-fs` (`CreateFileW`, `FileIdInfo`, `FileStandardInfo`) and the main-database handle
check (`SQLITE_FCNTL_WIN32_GET_HANDLE`) now have **runtime** evidence, on a real Windows runner,
for the scenarios the focused suites exercise. That is the first time the Windows platform code has
been both compiled and executed by a Windows toolchain, and it retires the "Windows runtime
unverified" wording A-013 and A-018 carried.

**What it does not establish.**

* **Not every Windows filesystem, and no network share.** The run exercised the runner's own local
  scratch filesystem, which supports hard links. `FileIdInfo` is not universal: a filesystem or
  redirector that cannot supply a 128-bit file id, or that reports no usable link count, answers
  `Unknown` and the open is refused. That fail-closed direction is unchanged and untested here.
* **Long paths remain unvalidated.** `CreateFileW` is called without the extended `\\?\` prefix.
* **`s31_sidecar_alias` and `s31_lease_key` compile on Windows but were not selected for
  execution.** The lane runs only `s31_alias_safety` and `s31_windows_identity`; the sidecar-alias
  and lease-key suites are Unix-only in substance (hard links, symlinks), so the **sidecar alias
  family is still unevidenced on Windows**.
* **`orxnud-store`'s lib tests still do not run on Windows**, so `Backup::publish`'s
  replace-existing claim and F-26b's durability behaviour are still argued from the platform's
  documented API shape rather than measured.
* **Windows isolation is still NOT PROVEN.** There is no Job Object or AppContainer backend, and
  a Tier-1 execution is refused there rather than degraded. V-29 is unchanged by this run.
* **The Unix pathname-to-SQLite-connection race, the sidecar pathname-to-open races and the
  derived staging-sidecar concern remain open**, exactly as the F-26c row states.

**The timeout claim, stated narrowly.** The `windows-portability` job ran from 13:53:20Z to
13:56:38Z — **3 minutes 18 seconds** — against its 20-minute timeout. That is the whole of the
claim: the job completed comfortably inside the limit with the bundled-SQLite build. It is **not**
evidence that 20 minutes is sufficient under heavy runner load, and the lane has not been
load-tested.

**The overall workflow run is `failure`, and that is recorded here rather than smoothed over.**
The `Linux gates (G1-G11)` job failed at G9 on
`orxnuctl::cli_e2e a_model_initiated_read_is_approved_through_an_interactive_confirmation`: the
hosted Linux runner reports `host cannot isolate`, and the daemon refuses the approved read with
`-32043 sandbox-unavailable`. The failure is **independent of Windows**, is identical in runs
39602421731, 39610413735 and 39611931128, and is not addressed by this amendment.

**What made the lane compile (test-only).** Two commits on the validation branch, neither of which
touched production behaviour:

* `811907a` — `crates/orxnuctl/tests/cli_e2e.rs` is now `#![cfg(unix)]`, and the Unix-only imports
  in `crates/orxnud-store/tests/s31_lease_key.rs` and
  `crates/orxnud-store/tests/s31_sidecar_alias.rs` are gated to the Unix cases that use them.
  Without this the Windows lane could not compile the `orxnuctl` test target at all (`E0432` for
  `rustix::pty`, `E0433` for `std::os::unix::*`).
* `6034d89` — the `orxnud-platform-fs` unit test
  `the_link_count_of_a_file_is_one_until_it_is_hard_linked` asserted `Some(1)` unconditionally
  while its own `#[cfg(not(unix))]` block asserted `None`; the two cannot both hold off Unix, so
  the test could never pass on Windows. The `Some(1)` assertion is now `#[cfg(unix)]`.
  `hard_link_count` answering `None` off Unix is the documented contract, not a defect.

**Not claimed.** No finding is upgraded because selected Windows tests passed. F-26c remains OPEN
because three of its four residual items are live — the Unix path observation, the sidecars, and a
hard link created after the handle observation — and S-31 still awaits an explicit acceptance of
the narrowed threat model. This is not a release-readiness claim, and it is not a claim of Windows
support.

### A-012 — F-26b: durable roll-forward recovery, recovery-aware opening, and a durability refusal

**F-26b remains OPEN. S-11 and F-26 remain OPEN and are untouched. F-26c was untouched at the
time of A-012; A-013, A-017 and A-018 later changed it, and it remains OPEN.**

**What was built.** `crates/orxnud-store/src/recovery.rs` implements a durable roll-forward: a
verified staged image beside the database, a published `<db>.restore-intent` naming target,
staging, format version and expected **logical digest**, then an in-place install that is
idempotent and therefore repeatable after any crash. The state machine is three states read off
the pair of artefacts — `Idle`, `Prepared` (staging without intent: never committed),
`Outstanding` (intent published: must roll forward). The invariant is that **an intent exists
only if the image it names is complete, verified and durable**, which makes publication the
single commit point.

**WAL finalization, ordered by the measured evidence.** A validation pass against the pinned
SQLite (3.53.2) established that `Backup::new` preserves the destination's `wal` mode, that the
restored content lives **only in the `-wal`** while the destination connection is open, and that
removing the sidecars at that moment destroys the restore and leaves `disk I/O error`. The
implemented sequence is therefore: quiesce any existing log → install in place (never a rename) →
**close the destination connection** → explicit `TRUNCATE` if a log survives → close → *observe*
that no WAL content remains → read normally (with no log to mask it, that read is the main file)
→ compare digest → drop sidecars → fsync main and directory → clear the intent. Both WAL-present
and WAL-absent are handled, and the checkpoint is judged by observing the file rather than its
advisory counters.

**Recovery-aware opening, enforced and gated.** The check runs in
`ownership::acquire_shared`/`acquire_exclusive`, which is the real choke point — `Store::open`
is **not**, as an earlier audit established when the two `security_state.rs` constructors turned
out to open their own connections. Recovery takes its lease through `*_unchecked` variants so it
cannot recurse, and re-reads the state **inside** the exclusive lease so there is no window
between check and lease. **Gate G17** (`scripts/gate_policy.py g17`) fails a production
file-backed open with no lease above it; it is not a filename blacklist, and `#[test]`,
`#[cfg(test)]` functions and `#[cfg(test)]` mods are stripped first. Nine self-test cases cover
both directions; G13 is now **116/116** (the measured total; it was 104/104 when this row was written).

**Durability is enforced, not reported.** `Durability::require()` **refuses before anything
destructive** when the platform cannot make the intent durable. On Linux, file and directory
flushes are measured as supported. On Windows, `std::fs::File::open` on a directory fails, so
the intent's directory entry would not survive a crash — and the operation now **refuses**
rather than proceeding on an assumption. That is a measured limitation, not a documented
Windows support regression.

**Negative controls.** `without_a_published_intent_the_pre_restore_state_survives` shows the
pre-restore rows persist when no intent exists, so the roll-forward tests detect something real.
G17's injected unguarded open in `orxnud-store/src/task_repo.rs` was caught with the exact file
and line.

**Evidence.** `cargo test --workspace` 1793 passed / 0 failed / 7 ignored; G9 1790/1790,
annotated `(1 leaky)`. The earlier measurements of 1778 passed / 0 failed / 7 skipped with G9
1775/1775 and 1 leaky, and then 1789/1786, are retained as the dated records they were and are
superseded by this one.
`cargo fmt --all --check` and `cargo clippy --workspace --all-targets -D warnings` clean.
`CI=true ./scripts/ci-gates.sh` **all 17 gates pass**, G12 skipped for want of a release tag.

**Not verified, and why the finding stays open.**

* **No Windows runtime evidence of any kind.** `cargo check -p orxnud-store --target
  x86_64-pc-windows-msvc` fails on this host — `libsqlite3-sys`'s build script cannot find
  `lib.exe`. No Windows test ran. The Windows durability behaviour is *argued from the platform's
  documented API shape and refused in code*, never executed.
* **Native Windows directory durability is not implemented.** `FlushFileBuffers` on a directory
  handle with `FILE_FLAG_BACKUP_SEMANTICS` is the likely route; until it exists and is tested on
  a Windows runner, Windows cannot restore at all. That is a **functional restriction**, chosen
  deliberately over restoring unsafely.
* **Incomplete deterministic coverage.** Implemented and passing: crash after intent publication,
  refused open while recovery is incomplete, idempotent repeat recovery, staged-image and intent
  preservation on failure, and the negative control. **Not yet covered** by a deterministic test:
  failure before staging becomes durable, failure before/after intent publication as an injected
  error, failure during the in-place copy, crash between copy and checkpoint, a WAL persisting
  after close, a competing-reader `SQLITE_BUSY` during recovery, post-copy verification failure,
  and intent-removal failure.
* **Absorption is still possible**; it is now recoverable rather than prevented.
* No gate enforces the protocol's runtime correctness; G17 is defence in depth.
* **HISTORICAL, superseded by the bullet below: Gate G17 was implemented and its mutations passed,
  but it was NOT enabled in CI at that point.** Both
  bypass classes it detects were proven with injected violations -- an unguarded
  `Connection::open`, and a production call to `acquire_*_unchecked` from outside `recovery.rs`
  -- and `gate-selftest.py` still ran its 9 cases (G13 was then 104/104). What blocked enabling it
  is its own classifier: the `#[test]`-function stripper mis-reads
  `orxnud-daemon/src/runtime.rs` and reports six opens that are inside test functions as
  production, which would fail CI on a known false positive.
  **Two real bugs in the gate's scanning were found and fixed while doing this**, both of which
  had been silently blinding it: `code_only` blanks string literals (so it cannot find DDL,
  which *is* a string literal), and the `#[test]` stripper counted braces inside string
  literals, desynchronising and blanking **2002 of 2446 lines of `backup.rs`**. The second is
  why a gate is trusted only after a mutation proves it.
* **G17 NOW ENFORCES BOTH PROPERTIES, and is enabled in `ALL_GATES`.** The root cause of
  every earlier failure was one lexer defect, and it was not the one that had been
  assumed. `scripts/rustscan.py`'s `_RAW_PREFIX` omitted the standalone `r` prefix, so
  `r#"..."#` was not recognised as a raw string at all; and the raw-string *terminator*
  was built as a quote, the hashes, and **another** quote -- a three-character sequence
  that never occurs in Rust source. The search for it therefore always failed and the
  token ran to the end of the file: **216,876 characters of `runtime.rs` were
  classified as string content**, and every `{` in that span with them, including the
  `mod tests {` that the six false positives came from. A second defect: `_is_char_literal`
  accepted only `\` and `''`, so `'{'` was mis-read as a lifetime and its brace counted
  as code.
  All three are fixed, and the terminator defect is the one that mattered most -- the
  missing `r` prefix was a symptom of the same confusion.

  The stripper is now offset-based and structural: `rustscan.classify` labels code,
  string and comment content in one pass, `rustscan.delimiter_matches` pairs delimiters
  with a stack over that, and every blank is a length-preserving offset replacement
  (`rustscan.blank_range`), so production code adjacent to a test item is untouched
  byte-for-byte. No filename exemptions and no indentation heuristic are involved.

  Controls, each measured by the gate process's exit code:

  | Control | Required | Exit | Result |
  |---|---|---|---|
  | unguarded production `Connection::open` | fail | 1 | caught |
  | production `acquire_exclusive_unchecked` in `backup.rs` | fail | 1 | caught |
  | production `acquire_shared_unchecked` in `backup.rs` | fail | 1 | caught |
  | legitimate recovery calls in `recovery.rs` | pass | 0 | correct |
  | test-only power-loss helper | pass | 0 | correct |
  | six test-only opens in `runtime.rs` | pass | 0 | correct (0 of 6 visible) |
  | production code adjacent to a test item | scanned | 1 | correct |
  | clean repository invocation | pass | 0 | correct |

  A repository-wide lexical scan of all 169 Rust sources reports **no** string or
  comment run reaching EOF and **no** unbalanced delimiters. `rustscan` carries its own
  executable self-tests (`python3 scripts/rustscan.py`), including a negative control:
  reverting `_RAW_PREFIX` to the old expression makes them fail, which is how the defect
  was pinned rather than merely fixed.
  **What G17 still does not prove:** it proves the *structure* of the codebase, not the
  runtime correctness of the recovery protocol. It also remains a lexical analysis: a
  construct it cannot parse would be misclassified. It is defence in depth.

* **A superseded note, kept because it records what was believed and why it was wrong.**
  The previous revision of this row said the unchecked-lease property was unenforced
  because the stripper over-blanked. The over-blanking was real, but the mutations that
  appeared to demonstrate it were **injected into test-only code** -- `backup.rs`'s
  `pub fn path_for` lives inside a `#[cfg(test)] impl Backup` block, and a correctly
  blanking stripper removed the injected call along with the test block. The gate was
  right and the control was wrong. An earlier table in this row was also invalid because
  it inferred results by grepping coloured gate output, which cannot match the ANSI
  escape byte; every control is now measured by exit code. Control results, re-measured against the policy exit code (an earlier
  attempt at this table used a `grep` on the gate's coloured output that could never
  match, so all six rows were meaningless and have been discarded):

  | Control | Expected | Result |
  |---|---|---|
  | unguarded `Connection::open` in `task_repo.rs` | fails | **fails -- caught** |
  | `acquire_exclusive_unchecked` route in `backup.rs` | fails | **passes -- NOT caught** |
  | `acquire_shared_unchecked` route in `backup.rs` | fails | **passes -- NOT caught** |
  | legitimate call inside `recovery.rs` | passes | passes |
  | test-only opens | pass | pass |
  | six `runtime.rs` test opens | no violation | 0 of 6 misclassified |

  The two *unchecked* rows are false negatives and are the reason G17 stays out of
  `ALL_GATES`. Root cause is the test-function stripper, not the unchecked rule itself:
  the stripper that removes `#[cfg(test)]` function bodies **over-blanks**, and
  production code adjacent to a test function is blanked along with it, so the
  synthetic route in `backup.rs` was invisible to the rule. This is the unsafe direction
  -- an over-blank hides production code from the gate rather than merely mislabeling it.
  Two candidate implementations were measured and both are wrong: brace counting from a
  pristine source correctly stops after six `use super::{{...}};` groups leak, and
  indentation-based blanking over-blanks. `code_only` itself was verified sound for brace
  matching (it blanks string and comment braces by design). A correct implementation
  needs a single-pass lexer that tracks comments, strings and raw strings, character
  literals versus lifetimes, and nested block comments together -- not a bolt-on stripper.
* **The intermittent SQLite `FileLockingProtocolFailed` failure is RESOLVED. Root cause was a
  test-fixture collision, not the recovery protocol.** In `crates/orxnud-task/tests/durability.rs`,
  `a_migration_on_an_existing_file_takes_a_verified_snapshot` and
  `a_no_op_migration_takes_no_snapshot_and_leaves_none_behind` both called
  `dir("mig-snapshot")`. `dir` derived its path from `std::process::id()`, and `cargo test`
  runs tests in threads of one process, so the two tests shared one `state.db`; `dir` also
  does `remove_dir_all`, so whichever started second unlinked the database out from under
  the other mid-migration. SQLite answers that with `SQLITE_PROTOCOL` (extended code 15,
  "locking protocol"), which is why the failing test alternated and why each passed in
  isolation. The F-26b snapshot/staging work widened the window, so a latent collision
  began to lose the race.
  Fix: `dir()` is now unique per **call** (atomic counter appended to the tag), which is
  the actual defect -- the tag was assumed to name exactly one test. Before/after control
  on the same machine: the old fixture fails **2 of 6** runs, the new one **0 of 6**;
  `cargo test --workspace` then passed **4 of 4** runs at 1778 passed / 0 failed.
* **A rejected first fix, recorded because it was wrong:** an attempt was made to stop
  `MigrationError::RecoveryRequired` from wrapping unrelated errors, by returning the
  underlying error when the recorded version was unchanged. That is incorrect, because
  each migration runs in its own transaction, so a genuinely partial migration *rolls
  back* and never advances the recorded version. It broke two existing S-31 tests
  (`a_failing_file_backed_migration_hands_back_a_snapshot_that_exists_and_verifies` and
  `a_failed_migration_replaces_a_snapshot_that_does_not_verify`). The hunk was reverted;
  `RecoveryRequired` deliberately stays broad -- any migration failure hands back a
  snapshot, and the fixture fix removes the error that was being mislabelled.
* **G9 is intermittently failing on nextest's leak count, and the signal is racy.** Four
  consecutive `cargo nextest run` invocations on an identical tree reported **1775 passed,
  0 failed** every time, with the leak count varying `1, 2, 1, 2`. No test fails; only the
  `(N leaky)` annotation varies, and G9 fails when it reads 2. This is nextest's post-exit
  fd/child-process scan being nondeterministic, not a demonstrated descriptor leak, and it
  is **not** attributed to the F-26b work. G9 was **not** weakened to hide it.
* **The nine F-26b recovery scenarios are now covered by deterministic tests.** They live in
  `crates/orxnud-store/src/recovery.rs`, module `scenarios`, and they drive the *production*
  protocol: the same `publish_intent`, `install_staged` and `complete_outstanding_restore`
  the runtime uses, reached through the ordinary `Store::open` path wherever a restart is
  involved. The only test-only thing is *where* a failure is injected.

  The injections are `#[cfg(test)]`-only seams (`recovery::seams`) at real operation
  boundaries: before the intent is published, after it is durable, part-way through the
  in-place copy, before the log is finalised, at the post-copy verification, and before
  the intent is cleared. They do not exist in a production build, they are per-thread and
  one-shot, and they cannot weaken locking or ownership: they only make an operation
  return an error that it would otherwise have returned had the underlying operation
  failed.

  Every injected-failure test asserts that its fault **actually fired**, and the suite
  was mutation-checked: with the seams disabled, exactly the six fault-dependent tests
  fail and the five that construct their conditions directly still pass. A test that
  passes because the fault never triggered would be worse than no test.

  The scenarios, and what each proves:

  | # | Scenario | Result |
  |---|---|---|
  | 1 | failure before the staged image is durable | no intent is published; the live database is served unchanged; the abandoned staging file is discarded |
  | 2 | failure immediately before the intent is published | the live database is byte-identical; the state is `Prepared`, never `Outstanding` |
  | 3 | failure immediately after the intent is published | the intent is durable and authoritative; the next ordinary open rolls forward to the staged content and clears the intent |
  | 4 | failure during the in-place copy | the live database is genuinely partial; the staged image and intent survive; the partial database is refused; the retry converges |
  | 5 | restart after the copy but before finalisation | the recovery is *retried*, not mistaken for completion -- proved by re-arming the fault and watching it fire again |
  | 6 | a log that survives the connection close | the condition is forced and verified, not assumed; the log is folded in and the sidecars removed **before** the intent is cleared |
  | 7 | a competing reader causes `SQLITE_BUSY` | the open is refused, the intent and the staged image survive, and the retry succeeds once the contention ends |
  | 8 | failure during post-copy verification | the intent and the staged image survive, the database is refused, and the retry converges |
  | 9 | failure to clear the intent | the data installation succeeded but the protocol did not, and the ordinary path still treats the restore as outstanding |

  Two negative controls were added as well: `removing_the_log_without_checkpointing_it_loses_committed_rows`
  demonstrates that naively deleting the `-wal` loses committed rows -- the behaviour the
  protocol's ordering exists to prevent -- and `an_outstanding_intent_is_never_read_as_absent`
  demonstrates that a malformed intent, and an intent whose staged image is gone, are both
  outstanding restores rather than "no restore outstanding".

  **AMENDED: the three defects the checkpoint review found are fixed.** (1) The shared
  acquisition took the lease *after* reading the recovery state, so a restore could publish an
  intent in between and crash, leaving the opener holding a lease on a database whose restore was
  outstanding. The lease is now taken **first**: a restore publishes its intent under the
  *exclusive* lease, so a held shared lease means no new intent can appear, and the read under it
  cannot be stale. The exclusive path was corrected the same way -- lease first, recovery under
  the held lease. The state is still re-read under the exclusive lease before installation.
  (2) `install_staged`, `publish_intent` and `clear_intent` are now `pub(crate)`: a dependent
  crate cannot reach them at all (proved by a compile error from an external probe), and G17
  refuses an in-crate call to them from outside the two modules that hold the exclusive lease.
  (3) The staged image's **parent directory** is now flushed before the intent is published. The
  previous call flushed the *database file* in place of the directory whose entry makes the staged
  file's name durable. Four new tests cover these: the shared lease is provably held before the
  recovery read, an outstanding intent causes recovery rather than a normal open, the staging
  parent's directory is flushed before publication, and a failed directory flush stops the restore
  before anything destructive.

  **F-26b remains OPEN.** These tests establish the protocol's behaviour on this platform
  under injected failures. They do not establish crash durability on Windows, where
  `std` provides no directory durability and the implementation therefore refuses to
  restore rather than proceed. They remain listed as
  missing in this row. F-26b is not close to closure.

### A-007 — S-30 (`S-11-RESTORE`): the restore path is now coordinated and logically verified

**F-26b remains OPEN.** This amendment records what was built and proven; it does **not**
close the finding. F-26 also remains open. S-11 and S-29 remain blocked.

**The ownership and coordination rule that was chosen.** `Backup::restore` is now
`pub(crate)` and takes a `&RestoreGuard`. The guard is `pub(crate)` with a private field, so
it cannot be constructed outside the crate. The only public entry point,
`Backup::restore_coordinated(db_path)`, acquires authority internally — the capability
survives, the unsafe primitive does not, and there is no step for a caller to skip. The guard
reads the target path from **itself**, not from a caller's argument, so a permit taken for one
database cannot authorise restoring another.

**What authority means, and what it deliberately does not claim.** `RestoreGuard::acquire`
runs `PRAGMA wal_checkpoint(TRUNCATE)` and **refuses** (`BackupError::Busy`) when SQLite
reports `busy != 0`, which is its signal that another connection holds a read transaction.
Measured first: `PRAGMA locking_mode = EXCLUSIVE` does **not** exclude a second handle (it
opened and read successfully), so it was not used and is not sufficient.

**Two design decisions were forced by measurement, not chosen.**

* **The copy is in place, not a rename.** `fs::rename` over a database file another
  connection has open **strands** that connection on the old inode: measured, the handle kept
  reading pre-restore rows while the writer saw the restored ones. The online backup API
  writes through the existing file and an open handle observes the restored state.
* **Sidecars are not deleted.** The first implementation removed `-wal` and `-shm` after the
  checkpoint as "belt and braces", and criterion 4(b) caught it: with an independent connection
  open, deleting the memory-mapped `-shm` left that connection failing with `disk I/O error`.
  That is exactly the hazard S-30's specification warned about, and it is why sidecar deletion
  is not the mechanism. An empty write-ahead log replays nothing, which is the property that
  matters; the in-place copy overwrites whatever the checkpoint folded in.

**What prevents a restore without coordination:** `restore` being `pub(crate)`. Verified
mechanically, not asserted — `crates/orxnud-store/tests/s30_restore_not_public.rs` compiles a
probe against the crate as an external consumer and requires it to fail on the mechanism.

**Acceptance results.**

| Criterion | Result | Evidence |
|---|---|---|
| 1 — stale `-wal`; stale `-wal` + `-shm` | **pass** | `criterion1_a_*`, `criterion1_b_*` |
| 2 — unreadable is failure | **pass** | `criterion2_an_unreadable_restored_database_is_a_failure_not_an_absence` |
| 3 — logical-state verification | **pass** | `criterion3_logical_comparison_detects_what_structural_checks_cannot` |
| 4(a) — mechanism prevents replay | **pass** | `criterion4a_the_guard_prevents_replay_before_the_copy` |
| 4(b) — independent handle | **pass** | `criterion4b_an_independent_open_handle_is_either_safe_or_refused` |
| 4(b) — coordination bypass | **pass** | `criterion4b_restore_cannot_be_reached_without_a_permit`, `criterion4b_the_public_entry_point_refuses_while_a_reader_holds_the_database`, `restoring_from_outside_the_crate_does_not_compile` |
| 5 — failure/interruption | **pass** | `criterion5_an_interrupted_restore_reports_an_error_and_keeps_the_snapshot`, `criterion5_a_snapshot_that_fails_verification_is_refused_outright` |

**Commands and outcomes.**

```
cargo test -p orxnud-store --lib -- criterion      11 passed, 0 failed
cargo test -p orxnud-store                         301 + 7 + 3 + 3 + 1 + 0 passed, 0 failed, 2 ignored
cargo test --workspace                             1723 passed, 0 failed, 7 ignored
cargo fmt --all --check                            clean
cargo clippy --workspace --all-targets -- -D warnings   clean, exit 0
CI=deny ./scripts/ci-gates.sh                      all selected gates passed (G12 skipped, no tag)
```

**Two tests were wrong before they were right, and both are recorded because the wrongness is
the evidence.** The compile-fail probe originally called `restore(&Path)` when the method takes
`&RestoreGuard`, so it failed on a **type mismatch** and would have reported success whether or
not the method was public — it proved nothing. It was rewritten to the real bypass shape and
then **mutation-checked**: with `restore`, `RestoreGuard` and `acquire` all made `pub`, the
probe compiles and the test **fails**, as it must. Separately, criterion 5's "interruption" first
deleted the target file, which is not an interruption at all — SQLite creates a fresh database
at the path and the restore succeeds — so the test would have passed without testing anything.
It now makes the target read-only, which is a real failure.

**Update 2026-10-14, after S-31: the cross-process gap recorded here is enforced by a stable
per-database lock file held across the whole restore lifecycle, with two-process evidence —
but F-26c REMAINS OPEN**, because at that time a hard-linked alias still bypassed ownership
(A-008 follow-up). Later evidence rejects the pre-existing alias in the tested paths (A-013, A-018, and A-019's Windows
run for the focused scope); the Unix pathname-to-connection race and the sidecar pathname-to-open
race remain open, and the Windows sidecar alias family is still unexecuted on Windows. **F-26b
remains open** on the narrower point below; **F-26 remains open** and belongs to S-11.

**F-26b stays open on a *different* ground, now F-26c.** The
in-process evidence above is sound and is not discounted: it establishes that a stale log no
longer resurfaces, that a live idle handle observes the restored state, that an active reader
is refused, and that the restore is compared logically before `Ok`. What none of it can reach is
a writer in **another process**. `RestoreGuard::acquire`'s checkpoint is an instantaneous check,
not a lease; a second daemon is not in this process's connection set, so its presence does not
make our checkpoint report busy; and the online backup API's destination lock covers the backup
operation, not the surrounding lifecycle. Some interleavings SQLite refuses on its own —
**refusing by accident is not a guarantee** and is not treated as one. Tracked as **S-31
(F-26c)**; the chain is **S-31 → S-30 closure → S-11**.

**What remains outstanding.** The invariant is enforced **within one
process**. Nothing coordinates a second *daemon process* against a first: `TaskService::open`
can run concurrently against the same database, and the guard would observe a reader and refuse
— safely — but there is no inter-process ownership. `Backup::take` and `Backup::verify` are
unchanged. And the underlying staleness question is unchanged: if a stale log is present when
`acquire` runs, the checkpoint folds it into the main file before the copy overwrites it, so a
**failed** restore could leave post-snapshot data absorbed rather than discarded. That path
returns an error rather than `Ok(())`, which is the required fail-closed behaviour, but it is
not a clean rollback and S-30 does not claim it is.

### A-006 — K.1's second half: a refuted *postcondition* was also a retry permission (F-17)

**This amends K.1, which is now half superseded.** K.1 closed the case "a verifier returns
`Refuted` for an execution that did not report success", and it closed it well. It stated, as
its own scope boundary, that "after admission, a `Succeeded + Refuted` is trusted, exactly as
V-92 chose to trust it". **That is the half that was wrong, and ADR-0056 withdraws it.**

K.1 also recorded "`Certainty`, `EffectStatus`, `TaskState`, `recover()` and its predicate are
all unchanged". `Certainty` and the certainty-to-status mapping are now changed; `EffectStatus`,
`TaskState` and `recover()`'s predicate are **not**.

**What changed.** Three routes issued the retry permission from postcondition evidence:

1. `certainty_of` mapped `Refuted` to `Certainty::Disproved`, which mapped to
   `EffectStatus::NotPerformed`. **The producer was removed, not the meaning.**
2. `effect_status_for_dispatch_failure` grouped `DispatchError::VerificationRefuted` with six
   genuine pre-execution refusals and answered `NotPerformed`. That grouping was the defect in
   one line: a post-execution finding sat beside `Policy` and `ClassEscalation`, which *are*
   decided before a process exists. Split out, now `Unknown`.
3. The audit journal recorded `VerificationRefuted` as `Failed`. Moving only the ledger would
   have produced `Failed` beside `Unknown` — the exact channel contradiction the conformance
   table exists to prevent. It caught this; the journal is now `Uncertain`.

`Certainty::Disproved` was deleted rather than left unconstructed. It encoded "the verifier
established that the effect did not occur", which no verifier in this repository can establish:
`WriteTextVerifier` re-reads bytes and cannot tell a genuine write-then-overwrite from a write
that never ran. Deleting the variant makes the invariant structural, and `clippy -D warnings`
(gate G6) requires it — an unconstructed variant is a `dead_code` failure. The arms that
consumed it kept their meaning for a future producer that *can* warrant it.

**Evidence.**

| Command | Result |
|---|---|
| `cargo test -p orxnud-daemon --lib` (pre-fix) | 1 failed — the F-17 regression, `Refuted { evidence: "…exists but holds 24 bytes, not the 6 requested" }` |
| `cargo test -p orxnud-daemon --lib` | **173 passed, 0 failed** |
| `cargo test -p orxnud-capability --lib write_text::tests::` | **8 passed, 0 failed** |
| `cargo test --workspace` | **1711 passed, 0 failed, 7 ignored** |
| `cargo clippy --workspace --all-targets -- -D warnings` | clean, exit 0 |
| `CI=deny ./scripts/ci-gates.sh` | G8 and G11 fail — see below |

Four mutations, each reverted after observation, **all caught**:

| Mutation | Caught by |
|---|---|
| M1 `effect_status_for_certainty`: `Unknown` → `NotPerformed` | the F-17 regression, the pre-existing `a_refuted_claim_from_a_silent_capability_can_never_become_a_disproof`, and one duplicate listing — 3 failures |
| M2 journal: `VerificationRefuted` → `Failed` | `the_two_channels_never_contradict_on_execution_certainty` |
| M3 `effect_status_for_dispatch_failure`: → `NotPerformed` | `a_refuted_verification_is_recorded_as_unknown_not_as_not_performed` + the two-channel table |
| M4 `certainty_of`: `Refuted` → `Established` | the F-17 regression + the silent-capability test — 3 failures |

**M1 survived its first run, and that is the most useful result here.** The regression originally
re-implemented the certainty-to-status `match` locally, so it tested its own copy: the production
mapping was mutated and 173 tests passed. The `match` was extracted to
`effect_status_for_certainty` and both the regression and K.1's existing chain test now call it.
A test that mints the answer it is checking passes against the defect; the extraction is what
made the seam real.

**Controls, none weakened to obtain a green suite.** `a_refusal_before_execution_still_earns_its_retry_permission`
is new and asserts `NothingAttempted` → `NotPerformed` survives. `an_unknown_row_stops_a_non_idempotent_task_from_being_retried`
(the `orxnud-store` control) and the three pre-existing refusal tests are unchanged and green.
`a_write_that_never_happened_still_proves_absence` was **renamed and re-justified** per ADR-0056
Decision 7: it still asserts `Refuted`, because the verifier's observation remains true — what
changed is what the consumer may do with it. A capability-side test
(`a_write_that_occurred_and_was_later_overwritten_is_refuted_and_survives_admission`) stops anyone
"fixing" F-17 by suppressing a true observation.

**Scope: F-17 remains PROBABLE EXPOSURE.** The competing write is staged in the workspace
between the adapter's write and the verifier's re-read, not raced. **No live-daemon reproduction
has been performed**; it needs a second write to land inside the verification window, which is
timing-dependent. What is proven is the mapping and its consequence through real admission, real
settlement, a real migrated database, and the real `recover`/`claim_specific` predicates — not
the reachability of the timing window.

**Known limitation, recorded rather than invented around.** A refuted non-idempotent effect now
settles to `NeedsVerification`, which is terminal and has **no exit** until S-29 supplies an
adjudication path. That is a stranding risk taken deliberately: the alternative was an
occasional duplicate non-idempotent effect with no human involved. S-04 remains blocked on S-29
and was **not** implemented here. No schema change was made; Option B remains unbuilt.

**Gate failures at the time of this slice, and what became of them.** G8 and G11 both failed on
four `rustls` 0.23.45 advisories (RUSTSEC-2026-0346/0347/0348/0349, all dated 2026-10-14).
Neither failure was caused by this slice, which modifies no dependency file.

Both were remediated afterwards by a lockfile-only bump, `rustls 0.23.45 -> 0.23.46`
(`cargo update -p rustls --precise 0.23.46`): a two-line delta — version and checksum — with
no transitive churn and no `Cargo.toml` edit, because `rustls = "0.23"` is a caret requirement
that already admits 0.23.46 and `tokio-rustls 0.26.6` requires `>= 0.23.27`. `CI=deny
./scripts/ci-gates.sh` now reports **all selected gates passed** (G12 skipped, no release tag).

**A correction to this row's earlier text.** The previous version of this entry attributed G8's
failure to `getrandom` being duplicated in `Cargo.lock`. That was wrong. G8 runs
`cargo deny check bans sources advisories`, which **includes advisories**; it was the `rustls`
advisories that failed it. The `getrandom` duplicate is a `warning[duplicate]`, not an error —
`cargo deny check bans sources` exits 0 with it present — and it has never failed a gate. It
remains in the lockfile (0.2.17 via `ring 0.17.14`, plus 0.3.4 and 0.4.3), was untouched by this
bump, and is left alone rather than suppressed.

**Reachability of the four advisories, assessed rather than assumed.** At `rustls 0.23.45` with
this repository's configuration — `default-features = false`, features `ring`, `std`, `tls12`,
`logging`, no `aws-lc-rs` — none of the four vulnerable paths is reachable:

| Advisory | Precondition | This repository |
|---|---|---|
| -0346 `Debug` leaks session secrets | a **custom** `ClientSessionStore` formatting session values with `Debug` | **Not applicable.** `transport.rs:269` uses `ClientConfig::builder().with_root_certificates(..).with_no_client_auth()`, i.e. the built-in store, whose `Debug` the advisory states is redacted. No `ClientSessionStore` impl in the tree. |
| -0347 ECH rejection leaks buffered data | `EchMode::Enable` | **Not applicable.** `EchMode` is never configured anywhere in the tree. |
| -0348 Brotli cert decompression 1 GiB alloc | the non-default `brotli` feature | **Not applicable.** Enabled features are `ring`, `std`, `tls12`, `logging`. |
| -0349 PQ downgrade via stored kx group | a PQ hybrid in `supported_groups`, with resumption storing it | **Not applicable.** The **`ring`** provider's `DEFAULT_KX_GROUPS` is `[X25519, SECP256R1, SECP384R1]` (`rustls-0.23.45/src/crypto/ring/mod.rs:181`) — `X25519MLKEM768` exists only in the `aws_lc_rs` provider, which this repository does not enable. There is no post-quantum preference to lose. |

The bump was made anyway: the fix is a patch release inside an already-permitted range, it costs
nothing, and "no advisory is currently reachable" is a statement about today's configuration
rather than a property that survives someone enabling `brotli`, adding a custom session store, or
switching crypto provider. The analysis is recorded so that a future change in any of those three
directions can be checked against this row.

| | |
|---|---|
| **event** | any change to `certainty_of`, `effect_status_for_certainty`, `effect_status_for_dispatch_failure`, the audit classifier for `VerificationRefuted`, or the `Certainty` enum |
| **date** | 2026-10-14 |
| **severity** | **High.** Silent drift re-opens an automatic repeat of a possibly-performed non-idempotent effect, with no human involved. |

### A-020 — SEC-003: the durable state was world-readable, and is now private to its owner

**What the finding was.** The platform creates a SQLite database — and the `-wal` / `-shm`
sidecars — with the process's umask applied, which under the common `022` is `0644`. The state
root was created by `create_dir_all` with no mode, so it was `0755`. Measured on a fresh daemon
state root:

```
755  state/            <- the state root
644  state/state.db    <- tasks, proposals, approvals, the audit journal
644  state/state.db-wal
644  state/state.db-shm
644  state/state.db.lock
700  state/workspace   <- already private
600  state/orxnud.sock <- already private
```

The socket and the workspace were private, so the boundary **looked** correct from the outside
while the durable state underneath it was readable by every other account on the machine. The
database holds every task, every parameter a model proposed to act on — including the literal
text a `filesystem/write-text` proposal would write — the approval ledger, and the
hash-chained audit journal.

**Resolution, in six parts.**

1. **The directory is the boundary.** `orxnud-daemon::Paths::ensure_state_root` restricts the
   state root to `0700` *before* anything is created inside it, so the platform's umask-derived
   mode never matters for reachability. It is called first in `Runtime::finish`, ahead of
   `attach_durable_security_state`, and a failure is fatal to the start.

2. **The file is private in its own right.** The store restricts the database and its sidecars
   as part of the guarded open, so the file stays private if it is copied or the directory's mode
   is later loosened. The store asks the platform through the capability it is already handed:
   `FilesystemPrivacy` is a supertrait of `FilesystemIdentity`, so the store's existing
   parameter carries the operation and no caller can hand the store an identity-only
   implementation and get a permissive default.

3. **A failure to secure is a refusal.** `alias::open_shared` / `open_exclusive` refuse the open
   with `OpenFailure::Privacy` when the platform cannot restrict the file. A store that opened a
   world-readable database and carried on would be a disclosure with a note attached, and there
   is no degraded mode to fall back to. In the restore path the refusal is
   `BackupError::Privacy`, **not** `BackupError::Ownership`: the two are different facts with
   different remedies, and an operator sent to look for a competing process is being sent to
   the wrong place.

4. **The copies are private too — in both the ways they can exist.** The store makes two
   **complete copies** of the database, and neither was private at first: the
   **pre-migration snapshot** (`state.db.pre-migration.bak`) and the **restore staging image**.
   The snapshot is created on *every* migration and is **deliberately kept** when a migration
   fails, because it may be the only good copy of the database — and it is the artefact an
   operator is told to keep and back up. Both are now restricted to `0600` **before** they are
   published, so a snapshot is *born* private rather than tightened after the fact (the
   publication is a rename, and a rename preserves the mode). `Backup::take` and
   `MigrationRunner::migrate` therefore **require** the filesystem capability: a
   snapshot-taking API that could not restrict what it takes would be a public way to produce
   a world-readable copy of the user's entire durable state.

5. **An *adopted* snapshot is made private before it is accepted.** A snapshot left at the
   canonical path by an **earlier** build is `0644`, and `migrate` reuses such a file because it
   may be the only good copy of a database whose last migration failed. It is now made private
   **before** it is accepted as the recovery point: the path is observed first (the store's own
   link-count rule, so an inode with a second name is refused rather than having that other
   name's object changed too), the restriction goes through a descriptor, and the identity is
   re-checked afterwards so a replaced path is refused. A refusal is **fail-closed and
   distinct** — `MigrationError::SnapshotPrivacy` for a file that could not be made private and
   `MigrationError::SnapshotAliasUnsafe` for one that could not be shown to be safe — and in
   both cases **the snapshot is left exactly where it was**, because overwriting it to work
   around a permission failure would destroy the recovery point the refusal protects.

6. **The diagnostic reports what was observed, not what the platform could do.** `--doctor`
   used to print `owner-only (0700 directory, 0600 database)` on the strength of a
   *compile-time capability check* — "this build has Unix mode bits" — which was false about
   the installation in front of the operator: a state root at `0755` and a database at `0644`
   were reported as owner-only. It now reads the modes
   (`orxnud_platform_fs::observe_owner_only`) and distinguishes **owner-only**, **NOT
   owner-only** (with the mode it saw), **absent**, **unverified** (it could not be inspected)
   and **not applicable** (the platform has no owner-only mechanism, so nothing was measured).
   It creates nothing and changes nothing: a diagnostic that repairs what it diagnoses cannot
   be re-read to check the repair. The **startup** banner is a different thing and still
   reports the **actual enforcement outcome** — the result of the real `ensure_state_root` call
   — not a capability check.

**Why the mode is set through a descriptor.** `restrict_file_to_owner` opens the path once and
changes the mode through that handle — `File::set_permissions` is an `fchmod(2)`. A
`chmod(2)` on a path is a different operation: the kernel resolves the name at the moment of the
syscall, so the object whose mode changes is whatever the name resolves to *then*, and a name
that is a symbolic link changes the mode of its **target**. The object's kind is checked through
the same descriptor (`File::metadata` is an `fstat(2)`), so "is it a regular file?" and "change
its mode" describe one object rather than two resolutions of one name.

**Why the creation mode is set twice.** `mkdir(2)` takes the mode **masked by the umask**, so a
`0700` request can arrive as `0000` — stricter than asked for, and useless, because the owner
cannot enter the directory either. `create_private_dir` therefore creates the leaf at `0700`
(never *more* permissive than owner-only) and then sets the mode exactly. The window between
the two is a window in which the directory is too strict rather than too open.

**The one umask the implementation cannot satisfy, and what it does about it.** Under
`umask 0777` the requested `0700` arrives as `0000`, and a directory at `0000` cannot be
**opened** — so the descriptor-based restriction cannot be performed on the object just
created. The behaviour is a **secure refusal**: the daemon does not start, no database is
written, no endpoint is bound, and the state root is left at `0000` — *more* restrictive than
asked for, so nothing is exposed. The artefact is recoverable, because `chmod` is governed by
ownership rather than by the mode: the owner may `chmod 700` it and the daemon then starts
normally. Making it work at any umask would need a pathname-based `chmod` after the fact,
which is the time-of-check / time-of-use shape the descriptor-based design exists to avoid, so
it is deliberately not done.

**What was deliberately not changed.** `orxnud-platform-ipc`'s `create_dir_all` was left alone:
that crate is handed an arbitrary endpoint path, and restricting its parent would change the mode
of a directory the program does not own. The daemon establishes the boundary for the state root
it owns, and the socket's own `0600` remains independently correct — which is what that
crate's comment now says, instead of asserting a `0700` parent that did not exist.

**Evidence.** `crates/orxnud-store/tests/database_privacy.rs` (7),
`crates/orxnud-store/tests/backup_privacy.rs` (4),
`crates/orxnud-store/tests/snapshot_adoption.rs` (3),
`crates/orxnud-daemon/tests/state_privacy.rs` (6),
`crates/orxnud-daemon/tests/doctor_privacy.rs` (4), one in-crate test in
`crates/orxnud-store/src/backup.rs` (the restore staging image) and one in
`crates/orxnud-domain/src/platform.rs` (the `NotApplicable` contract). They drive the
**production** paths against real files: a newly created database is `0600`; its sidecars are
`0600`; an existing `0644` database and an existing `0644` sidecar are tightened on the next
open; a **newly taken** pre-migration snapshot is `0600`; the restore staging image is `0600`;
an **adopted** `0644` snapshot is made `0600` before it is accepted as the recovery point; a
privacy failure at the adoption refuses the adoption, is classified as a privacy failure rather
than an ownership one, and **leaves the snapshot in place**; a snapshot reachable through a
second name is refused and left unmodified; the restriction holds under `umask 000` and the
state root is exactly `0700` under it (both proved in a child process, because the umask is
process-global state); under `umask 0777` the daemon **refuses to start**, writes no database,
binds no endpoint, and leaves a `0000` root that the owner can `chmod` back; an open that
cannot restrict the file is refused and the refusal is not reported as an ownership or alias
refusal; a database reachable through a second name is **still** refused; and `--doctor`
reports the **observed** modes — a `0755`/`0644` installation is reported as **NOT
owner-only**, a `0700`/`0600` one as owner-only, and an absent one as absent, with the
diagnosis changing nothing.

**Mutation validation, and what was actually run.** The repository's own harness,
`scripts/mutate.sh`, **could not be used against this tree**: it refuses a dirty working tree
(`mutate.sh:47-51`) and the whole SEC-003 change is uncommitted, because committing is
forbidden here. The substitute is an in-tree mutation with a proven revert, and the two are
**not** the same thing and are not presented as such.

* An **earlier** round of this work (before the F-1/F-2 follow-up) reverted three
  enforcement points and observed **8 of the then-10** privacy tests failing, the two that
  passed being the alias-preservation test and the workspace test, whose properties the
  mutation did not touch. **That experiment was not re-run in this follow-up**; it is recorded
  as history, and the "8 of the 10" wording referred to a suite that has since grown.
* In **this** follow-up, two mutations were applied and reverted in the working tree, each
  proved reverted afterwards (no mutation marker remained and the affected suite was re-run
  green):
  1. **The adopted-snapshot restriction removed** from
     `MigrationRunner::secure_adopted_snapshot` — **2 of the 3** `snapshot_adoption` tests
     failed (`an_adopted_world_readable_snapshot_is_made_private_before_it_is_retained` and
     `a_privacy_failure_refuses_the_adoption_and_preserves_the_snapshot`). The third, the
     two-names refusal, still passed, because the link-count refusal precedes the
     restriction — which is the correct ordering, and is why that test is not a detector for
     this mutation.
  2. **The capability-based claim restored** in the `--doctor` report — **2 of the 4**
     `doctor_privacy` tests failed
     (`a_world_readable_installation_is_not_reported_as_owner_only` and
     `the_report_never_claims_owner_only_from_a_capability_check`).

  So the mutation evidence for the two follow-up defects is **2 of 3** and **2 of 4** observed
  failures, and the full history is **not** a single re-run number. What the tests assert is
  an **exact mode** (`Some(0o600)`, `Some(0o700)`) rather than "not world-readable", so a
  regression to `0644` fails them; that specificity is the reason the mutation evidence is
  considered sufficient for these two defects, and it is not a substitute for running
  `scripts/mutate.sh` against a clean tree.

**The Windows contract, stated exactly.** Windows has no mode bits, so the platform answers
**`PrivacyOutcome::NotApplicable`** — a *distinct* answer, not a success that reads as a
restriction. The store, the audit journal and the approval ledger all **record** that outcome
(`Store::privacy_outcome()`, `SqliteAuditJournal::privacy_outcome()`,
`SqliteApprovalLedger::privacy_outcome()`) rather than implying a protection they did not
apply. The daemon prints the state root's privacy status at startup — the **actual outcome of
the real `ensure_state_root` call**, not a capability check — and `--doctor` prints the
**observed** status of the state root and the database, distinguishing owner-only, NOT
owner-only (with the mode it saw), absent, unverified, and not-applicable. The
store's decision is explicit: `NotApplicable` **allows the open** (refusing would break a
platform the product supports for storage, for a protection it does not offer) and **records**
the fact; an **error** refuses the open. What Windows actually offers is a per-user ACL on the
state root, inherited from the per-user state root above it — a **different mechanism with a
different threat model**, not owner-only, and **unproven** here (V-29). The daemon itself does
not run on Windows: the local IPC transport refuses there.

**Checks executed versus checks not verified.** Executed here: the whole workspace suite, the
CI gate suite, `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -D
warnings`, and the focused store / platform-fs / platform-ipc / domain / daemon privacy suites.
**Not verified here:** the Windows **runtime** behaviour of any of this. The MSVC workspace
check is blocked on this host by `cc-rs: failed to find tool "lib.exe"` — no MSVC C toolchain
for bundled SQLite — so the `NotApplicable` arm is **compile-checked, not executed**; only
`cargo check -p orxnud-domain --target x86_64-pc-windows-msvc` was run. The portable coverage
is the `PrivacyOutcome::is_restricted` unit test and the `NotApplicable` case in
`backup_privacy.rs`, both of which run on every platform. The three `s31_*` suites' test
**doubles** were modified — each gained a `FilesystemPrivacy` implementation — so "the Windows
suites are unchanged" is **not** true of them; their *assertions* are unchanged and their
coverage of the Windows identity path is unchanged, but the doubles' new trait method is
compile-checked only.

**Remaining, and accepted — recorded rather than left for a reader to assume otherwise.**
(1) The lease lock file `<db>.lock` is created by the platform with the umask applied and is
**not** restricted: it is a zero-byte `flock` target that holds no data and is unreachable
inside the `0700` root, but its mode does vary with the ambient umask. (2) The
SQLite-created **staging** copy is `0644` for the duration of the copy and is restricted only
afterwards; it is never published or retained before that, and it is inside the `0700` root, so
it is not reachable by another local account. (3) `PrivacyOutcome::NotApplicable` is
**overloaded**: `Paths::ensure_workspace` answers it for an *existing* workspace on Unix, where
it means "nothing was restricted here" rather than "this platform has no mechanism". No caller
reads that value today, but it is a trap for a future one. (4) A standalone `Daemon::start()` —
a library consumer, not the runtime — creates the state root at the ambient umask, because
`ensure_workspace` creates the root as a *parent* of the workspace; every production path goes
through `Runtime::finish`, which establishes the private root first. (5) **A symlinked snapshot path is followed, not refused.** Snapshot inspection follows symlinks, so if the canonical pre-migration snapshot path is a symlink it is the **target** that is observed, verified and restricted: the symlink itself is not refused, and the snapshot path is not explicitly required to be a non-symlink. The final acceptance review reproduced a case in which the target was the **live database**, and the restriction changed its mode from `0644` to `0600`. The effect is **tightening-only** and it requires the owner to control the protected state directory, so it is not a disclosure to another account — but the target-object substitution is a **residual**, not a fixed defect. (6) **The restricted descriptor is not directly bound to the observed identity.** The adoption observes the path identity, verifies the content by opening the path, restricts a **separately opened** descriptor, and then checks the path identity again. That final check **detects** a path substitution and refuses the adoption — but the descriptor that was restricted is not directly bound to the identity originally observed and verified, so a substitution inside that window is detected after the fact rather than prevented. The final acceptance review assessed the consequence as **same-privilege and tightening-only**, not a demonstrated cross-user disclosure, and identified binding the descriptor directly to the expected identity as a possible future hardening improvement. Neither (5) nor (6) is a fixed defect, and neither blocks the Linux MVP: both require the owner to control the protected state directory, and neither can make a path more readable.

| | |
|---|---|
| **event** | any change to `orxnud_platform_fs::restrict_file_to_owner`, `orxnud_platform_fs::create_private_dir`, `orxnud_platform_fs::observe_owner_only`, `FilesystemPrivacy`, `PrivacyOutcome`, `alias::open_shared` / `open_exclusive`, `Backup::take`, `Backup::restore`, `MigrationRunner::migrate`, `MigrationRunner::secure_adopted_snapshot`, `Paths::ensure_state_root`, the `--doctor` privacy report, or the IPC endpoint's parent directory |
| **date** | 2026-10-21 |
| **severity** | **High.** Silent drift re-opens a world-readable copy of every task, every proposed action and the whole audit journal, on a shared machine, with nothing in the running system able to notice. |


### A-021 — DATA-004: a pre-migration snapshot is now bound to the database it protects

**What the finding was.** `MigrationRunner::migrate` reuses a file already at the canonical
pre-migration path (`<db>.pre-migration.bak`) instead of taking a new one, because it may be the
only good copy of a database whose last migration failed. The reuse was gated on
`Backup::verify` alone — and `verify` establishes that the file **is a database**: it opens, it
passes `PRAGMA integrity_check`, it has a `schema_meta`, and that table has rows. Every one of
those is a statement about the file's **shape**. None of them is a statement about **whose** it
is.

So a complete, healthy SQLite database belonging to something else — a state directory copied
from another machine, a template, a database restored from elsewhere, a file left by another
installation — passed every check the store made, was adopted as *this* database's recovery
point, and the recovery that followed installed **that** database's rows over this one.

**Measured, before the fix.** A foreign, fully migrated database with one row of its own was
snapshotted through the production path and planted at the live database's canonical path. The
migration then failed, as it was arranged to; the recovery obligation pointed at the foreign
file; and the recovery the caller performs installed the foreign content:

```
canonical snapshot path: /tmp/data004-386336/state.db.pre-migration.bak
LIVE    database rows before: live-1
snapshot rows (foreign)    : foreign-1
migrate -> migration failed; a snapshot at /tmp/data004-386336/state.db.pre-migration.bak must be restored after releasing the database
recovery obligation points at: /tmp/data004-386336/state.db.pre-migration.bak
LIVE    database rows after : foreign-1
```

The live database's own row was **gone**, replaced by the other installation's, and the store
reported success throughout. The restore's logical verification did not object: it compares the
installed content against the snapshot it was handed, and both were the foreign database's. The
check was working, on the wrong pair.

**Resolution, in five parts.**

1. **The database says what it is.** A new table, `database_identity`, holds one row: a 128-bit
   hex identity, minted from the operating system's entropy (`RandomState`'s keys are OS-seeded
   and incremented per instance), mixed with the time and the pid, and read back inside the same
   `IMMEDIATE` transaction that created it. The `singleton` primary key is constrained to `1`, so
   the table holds exactly one row — which is not decoration: the insert is
   `ON CONFLICT(singleton) DO NOTHING`, and a table that could hold two rows would let a
   concurrent creator put a second identity beside the first.

   It is **not a migration**, and deliberately so. A migration changes the *shape* of a database
   and is recorded in `schema_meta`; this is a property of the *instance*. It is created before
   the first snapshot is taken — so that every snapshot this build takes carries it — and a
   database that has never been migrated still needs one.

2. **The snapshot carries it, because the identity is written first.** `migrate` gives the
   database its identity **before** it takes the snapshot, and `Backup::verify` now reports what
   it found (`VerifiedSnapshot::identity`). The ephemeral path creates it too, so an in-memory
   database and a migrated one have the same tables: "the schema contains exactly the declared
   tables" is true of one and false of the other otherwise.

3. **The adoption compares, before it touches anything.** The provenance check runs **before** the
   file is modified in any way: a file that cannot be shown to be ours is not made private, not
   adopted, and not overwritten. **No identity at all** is
   `MigrationError::SnapshotProvenanceMissing`; **another database's identity** is
   `MigrationError::SnapshotProvenanceMismatch`, naming both identities. Both leave the file
   exactly where it was — it is not this store's to delete, and it may be the only good copy of
   something. **That promise is kept by the callers' cleanup as well**, which is part 6 below.

4. **The refusal is classified as what it is.** Both variants map to
   `EngineErrorKind::Unavailable` in the task layer: the migration **did not proceed**, the
   schema is untouched, and the operator can act and start again. That is the same shape as
   SEC-003's privacy and alias refusals, and it is retryable for the same reason.

5. **A snapshot that vanishes is not a privacy failure.** The canonical snapshot path is shared
   by every process migrating the same database, and one of them finishing successfully removes
   the file the others are looking at. (That sharing has a second consequence, which this
   part does **not** cover: the removal is by pathname, so it can remove a *concurrent
   migrator's* published snapshot and leave that migrator's recovery obligation naming a file
   that is gone. That is recorded separately as **V-101** / **A-022**.) The adoption restricted the file it had verified, and the
   restriction failed with `ENOENT` — reported as a *privacy* failure, failing an open that had
   lost nothing. That was a **pre-existing** defect in SEC-003's adoption path: measured at
   **1 in 10** full store-suite runs on the tree without DATA-004's change. DATA-004's write
   (the identity is a transaction on the live database, and the write-lock traffic it adds
   stretches the window in which the file can disappear) made it reachable at roughly **1 in 2**,
   which is why it is fixed here: a file that is **gone** is now reported as gone
   (`Secured::Gone`), and the caller takes a fresh snapshot instead of failing the open. A file
   that is still there and cannot be made private is still refused, and is still left alone.
   After the fix: **16 consecutive green store-suite runs** in the implementation round (the
   measurement that produced the 1-in-10 and roughly-1-in-2 figures above is a
   load-stressed one, and those two rates are what *that* measurement produced — they are not
   universal rates). See "Checks executed" below for what was run in this follow-up round and
   what is inherited.

6. **The cleanup does not delete the canonical recovery snapshot.** The refusal says the file is
   left in place and tells the operator to move it aside — and the caller that cleans up after
   a failed *initialisation* used to delete it. The cleanup's guard was on whether the **live
   database** existed before the call, which says nothing about the file at the snapshot path:
   that file is not this call's, and it may be the only good copy of a pre-migration state.
   The rule is now the simpler one: **the cleanup removes the live database and its sidecars,
   and nothing else.** It does not touch the canonical snapshot path, whatever is at it — not
   a valid database, not a legacy snapshot, not a foreign one, and not a stray non-database
   file.
   The rule the cleanup is built on is unchanged and now explicit: **it removes what this call
   created.** This call publishes a snapshot at the canonical path only on the paths that end
   in a recovery obligation — the paths where the caller restores it — so on every path that
   reaches the cleanup, the file there was already on disk before the call.

   *Why there is no "it is only debris" exception.* There was one, and it was wrong in a way no
   care in the classification could fix. The exception classified the file at the path — by
   reading its first sixteen bytes — and then removed **the path**. Between those two steps the
   file at the path can change: another process migrating the same database publishes its own
   snapshot there, and the removal then deletes *that* snapshot, which is a valid recovery point
   of the same database.
   Nothing prevents that interleaving. The lease is keyed on the **database** path, not the
   snapshot path; the migration path holds only a **shared** lease, which does not exclude
   another migrator; and the cleanup runs after the connection and the lease have been dropped,
   so it holds no ownership lock at all. Publication is a `rename` over the canonical path,
   which is atomic as a replacement and takes no lock the cleanup honours. SQLite's own
   locking covers the database file, not the snapshot path.
   A `dev`/`inode` comparison immediately before the unlink would not close the window either —
   it narrows it to the instructions between the comparison and the unlink — and a same-directory
   rename would move whatever occupies the path at that instant, which is the same harm under
   another name. On POSIX there is no unlink-by-descriptor, so the only way to remove *that*
   file is to unlink a name known to refer to it, and the canonical path is not such a name.
   The check-then-delete sequence is therefore **gone**, not narrowed.

   *What is left at the canonical path, and who replaces it.* A stale **non-database** file may
   sit at the canonical path until the next successful migration publishes a fresh snapshot
   over it. That is safe and needs no special handling: `Backup::verify` refuses a file that is
   not a database, so the next migration takes the **take** branch, and `Backup::publish` renames
   the staged copy over the canonical path — an atomic replacement, staged, verified, restricted
   and alias-checked exactly as any other published snapshot is. The stale file is replaced by
   that publication, not by the cleanup. The live database and its sidecars are still removed on
   the cleanup path, so a failed first migration still leaves no half-built store behind.

**Evidence.** `crates/orxnud-store/tests/snapshot_provenance.rs` (5) — the finding itself, the
classification, the legacy case, and the identity's stability and uniqueness;
`crates/orxnud-store/tests/snapshot_adoption.rs` (4, one new: the vanished-snapshot case);
`crates/orxnud-task/src/error.rs` (1) — the classification of the refusals; and, in the
follow-up rounds, **6 tests added in `crates/orxnud-store/src/migration.rs`** — the cleanup rule
itself, the three production entry points that clean up after a failed initialisation
(`open_and_migrate`, `SqliteAuditJournal::open`, `SqliteApprovalLedger::open`) driven with a
refused candidate at the canonical path while the live database is absent, and the replacement
of stale non-database debris by the next successful publication — plus one **existing** test
reworded to the new contract
(`discarding_a_failed_initialisation_removes_the_database_and_its_sidecars`, which used to
require the snapshot to be removed with the database and now requires the opposite). Each of the refusal cases
asserts that the **provenance** refusal reaches the caller (not an ownership, alias or privacy
one), that the file is still there **byte-identical**, and that the live database is in the
intended failure state rather than holding the refused snapshot's content. The first
provenance test was written **before** the fix and **fails against the unmodified code**
(`left: "foreign-1", right: "live-1"`), so the defect is demonstrated rather than argued.

**Mutation-checked: 6 of 6 caught, 0 unobserved, 0 skipped** (the implementation round). The
comparison removed (3 tests fail); a missing identity accepted (1); the insert changed to one
that **overwrites** an existing identity (1); the identity created *after* the snapshot instead
of before it (2); the vanished-snapshot fallback removed (1); the error classification changed
to `Invariant` (1). The third of those was **not** caught at first: an "it already has one"
shortcut in `ensure_database_identity` returned the existing identity without touching the row,
so the insert's own semantics — which are what decide whether an existing identity is *kept* —
were never exercised. The shortcut was removed. It saved one small write transaction on a path
that only runs when there is a migration to apply, and it cost the only thing that matters here:
the evidence that the identity is stable.

**Mutation-checked in the F-A follow-up round: 4 of 4 caught, 0 unobserved, 0 skipped**, run in an
isolated copy of the working tree (the repository's own checkout was never mutated, and
`scripts/mutate.sh` was not used because it refuses a dirty tree). The cleanup removing the
canonical file unconditionally — the pre-fix behaviour — (5 tests fail); the header check
answering "yes" for every file, so debris is preserved (1); the header check answering "no" for
every file, so a candidate is deleted (5); and the `pre_existing` guard dropped from the cleanup
(2). Every temporary mutation was reverted and the copy was diffed against the working tree to
prove it. **The header check those two mutations exercised no longer exists**: the round that
removed the check-then-delete sequence removed it with it, because a classification that cannot
bind a removal to the file it classified is not a safe thing to keep.

**Mutation-checked in this round: 4 of 4 caught, 0 unobserved, 0 skipped**, again in an isolated
copy of the working tree (verified to contain the current uncommitted changes before it was
used, and diffed against the working tree afterwards to prove every mutation was reverted).
The cleanup unlinking the canonical path unconditionally — the behaviour this round removed
(6 tests fail); the classification inverted, so the cleanup deletes a file that *is* a database
(5); the `pre_existing` guard dropped from the cleanup (2); and the publication no longer
replacing the canonical path, so stale debris would survive it (8, including
`a_successful_migration_replaces_stale_non_database_debris`).

**Checks executed, and what each number is.** The counts below are separated on purpose,
because they are not the same kind of evidence.

*This round (the cleanup-race correction), run on the tree as it now stands:* the whole
workspace suite — **`1951 run, 1951 passed, 6 skipped`** (the figure is from the gate run
below; a separate run of the same command in the same round carried the **known pre-existing
flake** in `orxnud-task::durability n_workers_sharing_a_file_produce_exactly_one_winner_per_task`
— measured at 1/8 on the *pristine* tree under CPU load before any of this work — and no
other failure); the CI gate suite
(`CI=true ./scripts/ci-gates.sh`, **exit 0**, one gate skipped: G12); `cargo fmt --all -- --
check`; `cargo clippy --workspace --all-targets -- -D warnings`; and `git diff --check`. The
store crate on its own: `428 run, 428 passed, 1 skipped`. The focused migration-cleanup,
snapshot-provenance and snapshot-adoption suites were run individually and passed.

*The F-A round before it, whose numbers are superseded by the above but whose evidence
stands:* the workspace suite (`1950 run, 1950 passed, 6 skipped`), the gate suite (exit 0), the
store crate on its own (`427 run, 427 passed, 1 skipped`), and the red-before-green evidence
for its five new tests, produced in an **isolated copy** of the working tree
(`/tmp/opencode/fa-red`), never in the repository's own checkout: with the cleanup reverted
there, those five tests fail (`the refused snapshot must still be there`) and the other thirty
migration tests still pass.

*Inherited from the implementation round, and not re-run here:* the implementation round's own
suite run (`1945 run, 1945 passed, 6 skipped`) and gate run (exit 0); the sixteen consecutive
green store-suite runs; and the load-stressed measurements of the vanished-snapshot flake
(**1 in 10** on the tree without DATA-004's change, **roughly 1 in 2** with it). Those two
rates are what *that* measurement produced under CPU load; they are not universal rates, and
they are reported as measurements rather than as properties.

*Implementation-reported but not independently reconstructable from the persisted logs:* the
implementation round's "**25 green full-workspace runs**". Ten of those runs had the DATA-004
identity gate **deliberately disabled** (to measure the pre-fix flake rate) and were therefore
**not green** — the identity tests failed by construction — so the figure as written was wrong,
and this entry no longer states it. What the persisted logs in `/tmp/opencode/` support is
fifteen consecutive full-workspace runs with the gate enabled, of which one carried a
**known pre-existing flake** in another test (`orxnud-task::durability
n_workers_sharing_a_file_produce_exactly_one_winner_per_task`, measured at 1/8 on the *pristine*
tree under CPU load before this work began) and the rest were green; the mutation results of
that round (**6 of 6 caught**) are the implementation's report and were **not re-run here**,
because re-running them would mean mutating the tree this follow-up was told to preserve. This
round's own mutation results (**4 of 4 caught**) are in the isolated copy described above.

**Remaining, and recorded rather than left for a reader to assume otherwise.**

1. **The restore primitive is not bound.** `Backup::restore` and the public
   `Backup::restore_coordinated` will install any snapshot they are handed over the database in
   front of them, and `migration::recover_from_snapshot` will do the same for any path it is
   given. What is now bound is the **adoption** — the step that produces the recovery obligation
   the daemon acts on — so the obligation a migration hands back is a snapshot of this database.
   A caller that hands the restore primitive an arbitrary path is outside that binding, and the
   fix for it is not free: restoring a backup into a *fresh* database is a legitimate workflow,
   and a restore-side check would have to distinguish it from "restore the wrong database's
   snapshot" rather than refuse both. It is recorded here as an open edge, not claimed as closed.

2. **A snapshot written before the provenance table existed is refused.** A database whose
   canonical path holds a snapshot left by a build that predates the identity table cannot adopt
   it: the file alone cannot say whose it is, and neither can the code. The refusal is
   actionable — *"Move it aside and retry"* — and **the file is preserved**: by the adoption,
   which does not modify it, and by the callers' failed-initialisation cleanup, which does not
   delete the canonical snapshot path at all (part 6 above).
   This affects exactly one
   population: an installation that upgrades **after a migration failed** under an older build,
   where the leftover snapshot is the only good copy of the pre-migration state. That operator
   must move the file aside; the migration then proceeds normally, because the identity is
   created by the store and every snapshot it takes from then on carries it.

3. **The identity is a discriminator, not a secret.** It is stored in the clear, inside the
   database, and anyone who can read the database can read it. What it has to be is **unique per
   database instance** and **stable for the life of that instance**, and it is: it is a
   `RandomState`-derived value, not a secret key, and it is not derived from anything an
   outsider could compute. The threat it addresses is an accidental cross-database adoption —
   a copied state directory, a stale template, a database from another installation — not an
   adversary who can write to the state root (who can replace the database outright).

4. **A copy of the database carries the identity with it.** That is the intended behaviour: a
   copy of `state.db` and a copy of its snapshot still belong together, so the copy's snapshot
   is still adopted over the copy. The binding is between a snapshot and the database it was
   taken from, not between a snapshot and a path.

5. **The identity participates in `logical_digest`.** It is one more table in the digest, and
   both sides of the restore's logical comparison carry the same row, so the comparison is
   unaffected. It does mean the digest of a database changed when this change shipped — which is
   true of every schema change, and the restore protocol compares digests computed from the
   *same* pair of files, never against a stored constant.

| | |
|---|---|
| **event** | any change to `database_identity`, `MigrationRunner::ensure_database_identity`, `MigrationRunner::require_snapshot_of_this_database`, `MigrationRunner::secure_adopted_snapshot`, `Backup::verify`, `VerifiedSnapshot`, `MigrationError::SnapshotProvenanceMissing`, `MigrationError::SnapshotProvenanceMismatch`, `MigrationError::ProvenanceUnavailable`, the adoption branch of `MigrationRunner::migrate`, or the canonical snapshot path |
| **date** | 2026-10-22 |
| **severity** | **High.** Silent drift re-opens a cross-database adoption in which one installation's durable state is replaced by another's, with the store reporting success and the restore's own verification passing. |


### A-022 — the shared pre-migration snapshot path: a successful migrator's discard can remove a concurrent migrator's recovery point

**Status: OPEN — narrowed 2026-10-23. The named lost-recovery-point interleaving is fixed;
two residuals are recorded below.** This entry records a risk that the DATA-004 acceptance
review (2026-10-22) identified and deliberately did not fix, so that it is not lost between
rounds. It is a **separate finding** from DATA-004: DATA-004 binds a snapshot to the
database it protects *before adoption*, and this is about two migrators of the *same*
database sharing one pathname for the snapshot.

**What was observed.** `Backup::discard()` (`crates/orxnud-store/src/backup.rs:993`) removes
the canonical pre-migration snapshot **by pathname**:

```
    pub fn discard(&self) {
        let _ = std::fs::remove_file(&self.path);
    }
```

`MigrationRunner::migrate` calls it when the migration succeeds
(`crates/orxnud-store/src/migration.rs:703`), because a stale pre-migration copy should not be
left behind to be mistaken for a current one.

**The interleaving.**

1. Migrator A holds a `Backup` whose path is the canonical pre-migration snapshot path
   (`Backup::path_for(db_path)`, `backup.rs:310`) — either one A took or one A adopted.
2. Migrator B, migrating the same database, publishes a different valid snapshot at that same
   path. Publication is `std::fs::rename(staging, canonical)` (`backup.rs:377`): atomic as a
   *replacement*, and it replaces whatever was there.
3. Migrator A completes its migration successfully and calls `Backup::discard()`.
4. A's removal is by **pathname**, so it removes the file now occupying that path — B's
   snapshot.

If B's migration then fails, B hands back a recovery obligation
(`MigrationError::RecoveryRequired`, `migration.rs:723`) naming that path, and B's caller's
restore finds nothing: `Backup::restore` returns `BackupError::Missing` (`backup.rs:825`),
`recover_from_snapshot` maps it to `MigrationError::RestoreFailed` (`migration.rs:1071`), and
the daemon reports *"the migration failed and its snapshot could not be restored"*
(`crates/orxnud-daemon/src/task_service.rs:217`).

**Why the shared lease does not exclude it.** The lease is keyed on the **database** path
(`ownership.rs:196`), never on the snapshot path, and the migration path holds it **shared**
(`ownership.rs:530`, `try_lock_shared`), which does not exclude a second migrator: the
store's own `security_state::tests::concurrent_opens_of_one_database_all_succeed` opens one
database eight times at once. SQLite's transactions serialise the **database** file's schema
changes; the canonical snapshot is a separate file that those transactions never lock.
Publication and discard take no lock that each other honours.

**What it can and cannot do.** It can lose a **recovery point**, and it does so **loudly**:
the restore fails with "missing" rather than installing something. It does **not** silently
replace the live database with another database's content — the file A removes is a snapshot
of the **same** database, and B's restore fails rather than succeeding on a wrong file. It
does **not** weaken DATA-004: the provenance comparison (`migration.rs:666` and `:681`) runs
before any adoption, so the file A removes is a file that already passed the gate.

**It is pre-existing, and neither SEC-003 nor DATA-004 introduced it.** `Backup::discard` is
unchanged by the uncommitted work. DATA-004's cleanup correction (A-021 part 6) *reduced* the
number of places that remove that pathname from two to one.

**A related fact, recorded by A-021 part 5.** Part 5 observes that the canonical snapshot
path is shared between concurrent migrators and that "one of them finishing successfully
removes the file the others are looking at". That is the same shared-path fact, and part 5's
resolution — reporting a vanished file as `Secured::Gone` rather than as a privacy failure —
covers the *adopting* migrator's reaction to a file that vanished under it. It does **not**
cover the case recorded here, where the vanished file is the one the *other* migrator's
recovery obligation names.

**Implementation, 2026-10-23 — serialise the production path, and do not discard what you
adopted.** `MigrationRunner::migrate` now takes an exclusive `SnapshotLock` on a zero-byte
sidecar beside the canonical snapshot path before the snapshot decision, and holds it through
adoption or taking, the migration, the success discard and the failure return. The version is
read again under the lock, so a migrator that waited while another completed returns the
no-op result instead of acting on its stale view. The lock is released before `migrate`
returns, so it is not held across the caller's separate restore step.

`Backup` now records whether the file was **taken by this call or adopted**. `discard()`
removes only a file this call took. A successful migrator that adopted another migrator's
pre-migration snapshot therefore leaves that file in place: it may be the other migrator's
recovery obligation, and a success is not permission to consume someone else's safety net.
This closes the A-fails/B-succeeds sequence that the lock alone does not: B no longer removes
the snapshot A is still allowed to restore.

**Evidence.** `crates/orxnud-store/src/migration.rs`:
`the_snapshot_lock_excludes_a_second_holder` observes that a second open file description
cannot take the lock while the guard lives and can take it immediately after the guard drops;
`concurrent_applicators_of_a_non_idempotent_migration_both_succeed` now drives the production
`migrate` path from four concurrent callers (it previously used `migrate_ephemeral`
specifically to avoid the shared snapshot); `crates/orxnud-store/src/backup.rs`:
`discard_does_not_remove_an_adopted_snapshot` pins the adopted-file rule. The store package
test run passed after these changes; its library portion reported **361 passed, 0 failed, 1
ignored**, and the package's integration suites passed as well. The lock is an OS file lock
and is exercised here by two open file descriptions in one process; a separate **multi-process**
interleaving run was **not** added in this round.

**Residual 1 — an adopted snapshot can remain stale.** If A fails and B adopts A's snapshot and
succeeds, B correctly leaves it at the canonical path for A. A later migrator can then adopt
that older pre-A snapshot rather than a snapshot of the state immediately before its own
migration; if that later migration fails, the restore is to an older state. This is not the
lost-file failure above, but it is not a clean recovery point either. It is left **OPEN** and
is the reason V-101 is narrowed rather than closed.

**Residual 2 — direct `Backup` callers are outside the lock.** The lock is taken by
`MigrationRunner::migrate`, the production entry point. `Backup::take`/`Backup::existing` and
`Backup::discard` remain crate API primitives and do not acquire it; a caller that publishes
and discards directly is not serialised by this change. The production path is the path this
entry fixes, and no claim is made about arbitrary direct use.

**Not chosen: per-migrator snapshot paths.** That would remove the sharing at the root, but it
would also require changing how a recovery obligation is discovered after a crash and how the
next migrator adopts it. It was not attempted here. The earlier rejection of a check-then-unlink
by pathname still stands: the adopted-file flag and the migration lock are the bounds of this
fix.

| | |
|---|---|
| **event** | any change to `Backup::discard`, `Backup::publish`, `Backup::path_for`, `Backup`'s taken/adopted state, `MigrationRunner::SnapshotLock`, the snapshot decision in `MigrationRunner::migrate`, or the lease protocol in `ownership.rs`; and on any change that gives the canonical snapshot path a per-migrator name |
| **date** | 2026-10-22; narrowed 2026-10-23 |
| **severity** | **Medium.** It can lose a recovery point, and it does so loudly — the restore reports that the snapshot is missing, so the operator is not misled. The concrete lost-file interleaving is now fixed on the production path; the remaining stale-adoption and direct-API residuals are recorded above and V-101 stays OPEN. It cannot, by itself, replace the live database with another database's content, and it does not affect DATA-004's provenance gate. |


### A-023 — CONC-006: the continuation no longer holds the governed mutex across the model's network wait

**What the finding was, and what it is.** A `task/continue` request held the daemon's
single-writer governed mutex — the one every durable-state route needs — across the provider's
network round trip, so a slow model stalled every other request for the length of the call. The
`task/ai-propose` route had been split for exactly this reason long before (A-010's
"read-ordering" work and the `serve_lifecycle.rs` blocked-provider regression), and the
continuation had not been: the asymmetry was the finding.

**The scope is liveness and throughput, not data integrity.** Nothing on this path can install
another database's content, bypass an approval, or duplicate an effect: a continuation writes a
*proposal* and waits for a human, and the write is fenced by the store. The worst case was that
**other work waited** — including the daemon's own scheduler pass, which takes the same lock
(`crates/orxnud-daemon/src/serve.rs`: `run_scheduler_pass`).

**Measured, before the change.** A deterministic provider double that blocks inside the model
call, reached over a real socket, with `task/list` (a durable read, so it needs the governed
lock) as the probe — the same probe the `task/ai-propose` regression already used, and the same
reason it used that one: `daemon/status` takes **no** lock and would answer either way.

* on `task/continue`: `task/list` **did not answer within a 2 s budget** while the provider was
  blocked — 3 runs, 3 times; `daemon/status` answered, so the daemon was alive and it was the
  *lock* that was held.
* on `task/ai-propose`: `task/list` answered in **1.16 ms, 1.24 ms and 0.99 ms** over the same
  three runs.

**Configured bounds, which are not measurements.** The provider's own timeout is 60 s
(`crates/orxnud-daemon/src/http_provider.rs`: `DEFAULT_TIMEOUT`), the daemon's request deadline is
120 s (`crates/orxnud-daemon/src/serve.rs`: `ServeLimits::request`), and the lease is 30 s
(`crates/orxnud-task/src/limits.rs`: `EngineLimits::lease_duration_ms = 30_000`). The *measured*
fact above is that a lock-taking route could not answer inside a 2 s budget while a model was
waiting; it is not a claim about how long a real model takes.

**The lease semantics, and the honest limit of them.** The continuation's claim takes a lease of
`lease_duration_ms` — 30 s — and **nothing renews it while the model is being asked**: the
daemon never calls `heartbeat`, and never did. So a model that takes longer than 30 s outlives
its own claim, and the proposal write is then refused by the store's fencing rather than
persisted. That is a **pre-existing** condition, unchanged by this correction: with the mutex
held, the lease expired on exactly the same schedule and the same write was refused. It is
recorded here rather than glossed, because "the store re-validates" prevents a *stale write*; it
does not make a legitimate continuation succeed when its lease has lapsed. A task whose model
call outlasts the lease ends up refused at the write. **Correction (2026-10-22):** the sentence
that stood here also said the task was "reclaimed by the ordinary recovery path" and returned
to a claimable boundary; that was imprecise. Nothing reclaims a `Running` lease mid-run — there
is no expiry reaper, and `recover()` runs only at open/shutdown — so the task remains `Running`
under its expired lease until recovery or an operator acts. Expiry alone does not return it to a
claimable boundary. The refusal, not the reclaim, is the property that held. (A provider
*failure*, by contrast, does release the boundary through the fenced `release_to_boundary`.)
*Superseded later the same day by the follow-up below (after the
"What could not be exercised here" paragraph): a renewal was added, and a model call no longer
has to fit inside the lease. The paragraph is kept as the record of the state at the time of
this correction.*

**The change.** `continue_task` (`crates/orxnud-daemon/src/runtime.rs`) now runs the same three
phases as `ai_propose`:

* **lock** — read the task, refuse unless it is at a boundary, claim the next step, gather what
  the model will be shown, and record the disclosure the request will carry;
* **release the lock** — the governed guard is dropped before the model is asked;
* **ask the model** — no governed lock is held, and the provider runs on the blocking pool, so a
  slow model holds neither the mutex nor a runtime worker;
* **lock** — persist, or complete, under the store's own fencing.

Nothing was moved out of a store transaction, no second mutex was created, and the disclosure is
still recorded **before** the request that carries it.

**Why that is safe.** The lock was never the authority for what may be written; the store is.
`claim_next_step` is a conditional UPDATE inside one transaction, and `propose_action` re-reads
the task and its live lease holder inside its own transaction and refuses unless the task is
still `Running` under *this worker's* live lease; the proposal write is then a conditional
`UPDATE tasks ... WHERE id = ?1 AND state = 'running'`, whose zero-rows outcome is the refusal
"the task stopped matching before the proposal was recorded". Those fences are independent of the
mutex, and the mutex now orders the *reads and the claim* only. A task claimed away, completed,
cancelled or let-expire while the model was being asked is refused at the write; the stale
continuation's `release_to_boundary` is a fenced write too, so it cannot release a newer worker's
claim (the store's predicate is `WHERE id = ? AND lease_holder = ? AND lease_expires_at_ms > ?`).

**Regression tests, all deterministic (a latch and an explicit release, never a sleep as the
synchronisation).**

* `crates/orxnud-daemon/tests/continuation.rs::a_blocked_continuation_does_not_hold_the_governed_lock`
  — **new**: a blocked `task/continue` does not stop `task/list` answering; `daemon/status`
  answers too; and the released continuation finishes and persists its proposal (the task waits
  for a human).
* `crates/orxnud-daemon/tests/continuation.rs::a_cancelled_task_cannot_receive_a_stale_proposal_from_a_blocked_continuation`
  — **new**: the task is cancelled while the model is blocked — the cancel *proceeds*, which it
  could not do while the continuation held the lock — and the released continuation is refused
  and does not resurrect the task.
* Pre-existing and still green: `::a_boundary_is_claimed_by_exactly_one_worker` (two concurrent
  continuations, exactly one claim wins), `::a_provider_failure_returns_the_task_to_its_boundary_and_is_retryable`
  (the failure path still releases the boundary), `::a_multi_step_task_advances_across_a_verified_step_boundary`,
  and `crates/orxnud-daemon/tests/serve_lifecycle.rs::a_blocked_provider_does_not_stop_unrelated_requests`
  (the `task/ai-propose` half).

**Mutation-checked: 2 of 2 caught, 0 unobserved, 0 skipped**, run in an isolated copy of the
working tree that was verified to contain the current uncommitted changes (`scripts/mutate.sh`
was not used: it refuses a dirty tree, and nothing was staged or committed to satisfy it).

* **Holding the governed lock across the provider call** — the pre-fix shape — is caught: both
  new tests fail (`task/list must answer`, `task/cancel must answer`) and the other nine
  continuation tests still pass, so the new tests are specific to the defect.
* **Dropping the `release_to_boundary` on the provider-failure path** is caught by
  `a_provider_failure_returns_the_task_to_its_boundary_and_is_retryable`.

Two further mutations were run and are reported as **equivalent, not as missed detections**.
Removing the *state* read, or the *live-lease* read, or the `AND state = 'running'` from the
proposal's conditional UPDATE — each on its own — leaves the stale proposal refused, because the
other two fences still refuse it. Removing all three together **is** caught: the cancelled-task
test fails, which is what shows the new test pins the property rather than one fence of it.

**What could not be exercised here, and what covers it instead.** The scenario in which the
lease *expires* while the model is being asked needs the 30 s lease to lapse, and the daemon's
lease duration is not configurable per request, so a test would have to wait 30 s or add a
seam. No such seam was added *in this correction*; one **was** added later the same day — the
follow-up below, which is what its new tests use. The guarantee that case turns on is the
store's own fencing, and
it is covered by the store's existing production-path tests — `an_expired_lease_cannot_complete_even_with_the_right_holder`
and `a_zombie_whose_task_was_reclaimed_cannot_complete`
(`crates/orxnud-store/src/task_repo.rs`) — plus the cancelled-task test above, which exercises
the same conditional write through the daemon.

**Checks run (historical — this is the state before the follow-up; fresh counts are in the
follow-up's validation paragraph below).** `git diff --check`; `cargo fmt --all -- --check`;
`cargo clippy --workspace --all-targets -- -D warnings`; `cargo nextest run -p orxnud-daemon`
(457 passed, 0 skipped); `cargo nextest run -p orxnud-store -p orxnud-task` (682 passed, 5
skipped); `cargo nextest run --workspace --no-fail-fast`; and `CI=true ./scripts/ci-gates.sh`
(exit 0; one gate skipped, G12). No mutation was run in the repository's own checkout.

**Follow-up, later on 2026-10-22 — the claim is renewed while the model is being asked
(CONC-006, still A-023's record).** The honest limit above is closed: the continuation now
renews its lease while it waits, with the store's **existing** fenced `heartbeat` and no new
authority, mutex or store role.

**The mechanism.** `DurableEngine::heartbeat` already existed for heartbeat-config routes; the
follow-up gives it a second caller. `TaskService::heartbeat` wraps it (after `guard_running`, so
the renewal stops at shutdown), and the continuation's wait loop in `continue_task`
(`crates/orxnud-daemon/src/runtime.rs`, the `tokio::select!` over the pinned provider call) runs
a tick alongside the model wait: every `renewal_interval` (one third of
`EngineLimits::lease_duration_ms`; `runtime.rs`, and 900 ms → 300 ms in the test seam) it takes
the governed mutex **only for the renewal call**, drops the guard immediately after, and treats
zero rows as `Ok(false)` — "the claim is lost" — which normally ends the wait in
`RequestError::Conflict { reason: "claim-lost" }`: the task was cancelled, claimed away, or its
lease lapsed, so the answer could not be persisted and the request says so rather than asking
the provider to finish for nothing. A storage error from the heartbeat ends the wait in a
`task_fault` instead. The renewal's clock is read inside the store's `IMMEDIATE` transaction
(see the correction below), not before the wait for the write lock.

**Why that is safe.** The renewal is a **write-time-fenced** conditional UPDATE in the store
(`TaskRepository::heartbeat_at_write`):
`UPDATE ... WHERE id = ?1 AND lease_holder = ?2 AND lease_expires_at_ms IS NOT NULL AND
lease_expires_at_ms > ?3`, with the new expiry recomputed from the clock sampled **after**
`BEGIN IMMEDIATE` (`now_ms.saturating_add(lease_ms)`). It cannot extend another worker's lease,
cannot revive a cancelled task, and cannot extend a lapsed lease — each refused with `Ok(false)`,
the same refusal the completion tables use. It also cannot revive a lease that lapsed **while
the renewal was queued for the write lock**, because the predicate is evaluated against the
clock taken after the lock. Everything else is unchanged: the proposal persist and the boundary
return remain fenced writes, so a cancellation or a lost claim between a tick and the final write
is still refused at the write. The `Ok(false)` tick is *loss, not failure*: it reports the lost
claim honestly rather than converting it into exhaustion or a fault.

**The tuned bounds, which are not measurements either.** The lease is still 30 s
(`EngineLimits::lease_duration_ms`), so the tick runs every ~10 s; each tick extends from the
instant it actually writes, so a claim survives a provider call bounded by the 60 s provider
timeout (`http_provider.rs`) for as long as a tick lands every ≤ 10 s, and ticks wait on the same
governed mutex other durable writes use — serialized by the store's operation times, not by the
model call. A renewal can therefore be delayed by at most one other route's write at a time, and
the claim tolerates two such delays (10 s of slack per tick under the lease's remaining third)
before the lease can lapse; a lapsed lease is refused by the same `Ok(false)` path. The lease
policy itself is unchanged: no per-request lease overrides were built, and the
`lease_duration_ms` constant remains the one knob.

**The seam the new tests use.** `Runtime::start_with_engine_limits`
(`crates/orxnud-daemon/src/runtime.rs:644`) is a **runtime-construction** parameter, not a
per-request one: it threads an `EngineLimits` through `finish`/`build` into `TaskService::open`
so a test can say "lease ≈ 900 ms" and still exercise the production `continue_task` path. It
carries a delete-when-covered marker in its doc comment, it is grep-adjacent to every other
construction-site, and it deliberately does not widen what a *call* can demand of a lease.

**The persistence-boundary correction (added after the acceptance review).** The follow-up as
first recorded renewed the claim but still let a pre-wait timestamp decide the final lease
fence, so one of its claims was false in the state it described. `continue_task` captured `now`
**before** the provider wait (`runtime.rs:2178` at the reviewed revision) and passed that value
to the final completion and, through `ProposalWrite.now`, to `propose_action`. The store's fence
compares the value it is given with `lease_expires_at_ms`; a pre-wait value is before the expiry
by construction, so an expired lease with an unchanged holder and state **passed** the expiry
check. "The unrenewed lease is refused at the write" was therefore not a property of that code:
with the renewal it passed because the lease was live; without it, it would have passed on the
stale timestamp, and only the holder/state clauses could have refused it. The same defect was on
`task/ai-propose`.

The correction moves the clock to the write, not the call:

* `TaskRepository::propose_action_at_write`, `complete_with_at_write` and `heartbeat_at_write`
  accept a clock closure, call it **after** `self.tx()?` (`BEGIN IMMEDIATE`) has acquired the
  write lock and before the state-changing statement, and use that value for the fence, the
  row timestamps and the event. The existing fixed-timestamp methods remain for deterministic
  callers (the store's tests, and paths that do not span a wait). `DurableEngine` and
  `TaskService` carry the same wrapper pairs.
* `continue_task` and `ai_propose` now use the at-write variants for proposal, completion and
  renewal. `ProposalWrite.now` is gone. The pre-wait values (`claimed_at`, `gathered_at`) are
  used only for `claim_next_step` and for naming the proposal id. `release_to_boundary` is also
  an at-write fenced completion; it no longer receives a caller timestamp.
* The time source is the daemon's system clock (`crate::task_service::now_ms`), read at the
  write. `clock_now_ms` remains only on the pre-wait gather path. The renewal cadence is
  unchanged at lease/3. Cancellation clears the lease and the next renewal returns `Ok(false)`;
  a lapsed lease is refused by the predicate; a provider failure still returns the task to its
  boundary; a heartbeat error still becomes a `task_fault`.
* **Why an expired lease now fails even with an unchanged holder and state:** the fence is
  `holder != worker || now >= lease_expires_at_ms`, with `now` sampled after the lock. A wait
  that outlives the lease is now *inside* `now`, so the write is refused. The completion UPDATE
  repeats `lease_expires_at_ms > ?3`, so there is no second chance between the check and the
  write in the same transaction.

**Regression tests, deterministic (a latch and an explicit release, never a sleep as the
synchronisation; waits only advance renewal cadence).**

* `crates/orxnud-daemon/tests/continuation.rs::a_continuation_survives_a_model_call_longer_than_the_lease`
  — **corrected**. The old test slept `SHORT_LEASE_MS * 2`, asserted only `state = running`,
  never read the lease, and therefore passed whether or not the renewal existed; it also did not
  perform a second continuation, and its claim that the task ends at a "claimable boundary" was
  wrong (the persisted proposal leaves it `waiting-for-user`). The corrected test holds a
  latched provider for **three** lease durations, reads `state`, `lease_holder` and
  `lease_expires_at_ms` from the daemon's database, asserts the lease is **live** (with a
  bounded poll, not a fixed instant), asserts the expiry advanced past the claim's expiry, then
  asserts the continuation succeeds, the task is `waiting-for-user`, exactly one proposal exists
  for step 2, and that proposal's `created_at_ms` is **at or after the instant the test released the
  provider** — the direct witness that persistence sampled its own clock. Mutation `B` below shows this last
  assertion fails when the pre-wait clock is restored, even with renewal working.
* `crates/orxnud-daemon/tests/continuation.rs::the_governed_lock_is_released_between_renewals`
  — `task/list` answers inside its budget while renewal ticks are running, so the tick's lock is
  held for the heartbeat call only, not between ticks.
* `crates/orxnud-daemon/tests/continuation.rs::a_cancelled_task_is_not_revived_by_a_renewal`
  — the task stays cancelled and the request reports `claim-lost`; the released continuation's
  cleanup does not resurrect it.
* `crates/orxnud-task/tests/v102_heartbeat_fencing.rs` — **seven tests** over a real store
  connection: the five heartbeat-clause tests (`a_heartbeat_extends_a_lease_its_worker_still_holds`,
  `a_heartbeat_cannot_extend_a_lease_that_has_lapsed`,
  `a_heartbeat_cannot_extend_another_workers_lease`, `a_heartbeat_cannot_revive_a_cancelled_task`,
  `a_heartbeat_reports_a_storage_failure_as_a_failure`) plus the two persistence-clock tests
  (`a_proposal_at_write_is_judged_by_the_write_clock_not_the_claim_clock`,
  `a_completion_at_write_is_judged_by_the_write_clock_not_the_claim_clock`). The latter two use
  the same worker, row and pre-wait constant `NOW`: an expired write clock is refused and leaves
  the row untouched; a live write clock is accepted and the row carries that clock, not `NOW`.

**Validation, fresh after the correction (2026-10-22).** `git diff --check` exit 0;
`cargo fmt --all -- --check` exit 0; `cargo clippy --workspace --all-targets -- -D warnings`
exit 0; focused `cargo nextest run -p orxnud-daemon --test continuation -p orxnud-task --test
v102_heartbeat_fencing` **21 passed, 0 failed, 0 skipped**; `cargo nextest run -p orxnud-store -p
orxnud-task --no-fail-fast` **689 run, 689 passed, 0 failed, 5 skipped**;
`cargo nextest run --workspace --no-fail-fast` **1963 run, 1963 passed, 0 failed, 6 skipped**
(the six are the ignored child-process entry-point helpers; 2 sandbox watcher "leaky" flags
pre-date this work — `a_repeated_kill_stays_deterministic` and
`cgroup_kill_terminates_a_member_that_forked_a_descendant`); `CI=true ./scripts/ci-gates.sh`
exit 0, all selected gates passed, **G12 skipped** (the gate script's recorded skip). G15
initially failed on three private intra-doc links in the new store docs; the links were made
plain code spans and G15 then passed. The earlier workspace counts in this block (1961 passed /
6 skipped) and the original follow-up's mutation counts are **historical**; the numbers above
are the fresh run.

**Mutation-checked: 5 of 5 re-runnable mutants caught, 0 missed, 0 unobserved, 0 skipped**, in an
isolated copy of the working tree verified file-identical to it before and after (`cmp` on every
changed source/test file); nothing was staged, committed or mutated in the repository's own
checkout, and `scripts/mutate.sh` was not used (it refuses a dirty tree).

* caught — `renewal_interval` changed to one hour, i.e. renewal effectively disabled: the
  corrected survival test fails after the three-lease wait because the observed lease is no
  longer live (`("running", Some("w1"), Some(<expired>))`). This is the acceptance case.
* caught — the **original defect reconstructed**: `ProposalWrite` regains `now` and the proposal
  uses `propose_action(..., now)` with the pre-wait value, renewal left enabled. The
  continuation itself succeeds (the renewed lease is live), but the test fails on
  `created_at_ms < released_at` — the proposal was stamped ~2.7 s before the release signal, so
  before the provider answered.
  This shows the test pins the persistence clock independently of the renewal.
* caught — `renewal_interval` changed to the **full lease** instead of lease/3: the tick fires
  exactly at the expiry instant, where the fence is already false; the survival test fails.
* caught — the store heartbeat's `lease_holder = ?2` dropped (replaced by an always-true
  predicate that keeps the parameter count): `a_heartbeat_cannot_extend_another_workers_lease`
  fails.
* caught — the store heartbeat's `lease_expires_at_ms IS NOT NULL AND lease_expires_at_ms > ?3`
  dropped: `a_heartbeat_cannot_extend_a_lease_that_has_lapsed` fails.
* **not run (source-reasoned, not a detection claim):** the daemon tick's `Err` arm turned into
  "renewed" — the daemon head still has **no deterministic seam** to make
  `TaskService::heartbeat` return a storage error while a continuation waits; the property is
  pinned where the failure can be produced, by
  `a_heartbeat_reports_a_storage_failure_as_a_failure`. The historical record's 8-caught /
  1-missed / 1-equivalent count belongs to the earlier mutation session; its artifacts were not
  preserved and it is not re-verified.
* **not run (structural):** the governed mutex hoisted back across the provider wait. That is
  not a one-line mutation, the previous session's caught result was not preserved, and this
  record does not re-assert it. The property is covered by
  `a_blocked_continuation_does_not_hold_the_governed_lock` and the `ai-propose` sibling, which
  are green.

**A harness hazard observed during the mutation work, reported rather than hidden.** The mutant
runs used the repository's `target/` through `CARGO_TARGET_DIR` while building an isolated copy.
After restoring the copy, the first `cargo nextest run -p orxnud-store -p orxnud-task` in the
real checkout reported `engine::tests::a_heartbeat_from_a_zombie_does_not_revive_its_lease`
failing once; that is precisely the symptom of the dropped-expiry mutant, and the same test
passed under `cargo test` and under a per-test nextest run immediately afterwards. No source in
the real checkout was mutated (checked by `cmp`/`git diff`), and after `cargo clean -p
orxnud-store -p orxnud-task -p orxnud-daemon` the full 689-test store/task run and the 1963-test
workspace run passed with no source change. The linkage to the shared target directory is a
plausible explanation, **not a proven one**; the durable conclusion is that a shared
`CARGO_TARGET_DIR` across a mutated copy and the real checkout is not a trustworthy validation
harness here. The fresh validation counts above were produced after that clean rebuild.

**Residual, not claimed by the follow-up.** Three: (1) the daemon-head storage-error seam just
described; (2) the seam that makes the new tests possible is **construction-time only**
(`start_with_engine_limits`), deliberately not reachable from a request — no per-request lease
authority was added, and the lease policy remains the one `EngineLimits::lease_duration_ms`
knob; (3) a shutdown during a long model call is not integration-tested. The earlier record
described that path as `guard_running` refusing pending ticks and the wait ending in a
`task_fault`, but **`TaskService::shutdown` has no production caller**: production shutdown
drops the serve future (the request future is cancelled; `serve.rs` drains for 5 s and then
drops the `JoinSet`), so `guard_running`'s refusal is a **test-only** path and is not the
production shutdown shape. Production shutdown leaves the claim to its lease expiry and ordinary
recovery; that is read-reviewed, not exercised, and is **not claimed** as a proven shutdown
path. The cancellation and expiry behaviour that *is* claimed is the `Ok(false)` / `claim-lost`
path above, pinned by `a_cancelled_task_is_not_revived_by_a_renewal` and the engine clause
tests.

**A separate finding, deliberately not merged.** The pre-migration snapshot path is shared
between concurrent migrators of the same database, and a successful migrator's `Backup::discard()`
removes it by pathname. That is **V-101** / **A-022**, it is a different mechanism, and nothing in
this correction touches it.

| | |
|---|---|
| **event** | any change to the lock scope of `continue_task` or `ai_propose`, to `call_provider`, to the provider timeout, to the request deadline, to `EngineLimits::lease_duration_ms`, to the fencing in `TaskRepository::propose_action` and `TaskRepository::complete_with`, to the persistence-clock variants `TaskRepository::propose_action_at_write` / `complete_with_at_write` / `heartbeat_at_write`, to `TaskService::heartbeat` or the renewal tick in `continue_task`, or to the fencing in `TaskRepository::heartbeat` and `DurableEngine::heartbeat` |
| **date** | 2026-10-22 |
### A-024 — TEST-001: skipped guards record honestly, and a producer record is bound to the full test identity

**The finding.** The TEST-001 inventory reported 35 test functions in which the only reachable
behaviour on a host without the required guarantees was an early return, a branch that
asserted nothing, or a tautology. They were not one kind of test. The 14 sandbox paths were
made vacuous by a host without the cgroup or namespace guarantees they exercise; the 21
capability/daemon paths were made vacuous by an early return or a macro-expanded skip. `crates/orxnud-capability/tests/cli_e2e.rs` was inspected as well
and is **not** in this set: its nine refusal paths assert a failed status, the absence of the
`sandbox guarantees` message, and that no target artefact was produced. The audit's "11+" was a
sandbox-only lower bound, not the full count; the matrix macro alone hides eight delegation sites.
One additional path, `resources::pids_max_and_cpu_max_are_separate_capabilities`, was silently
skipped through `if let Ok(...)` and is now tracked too, which is why the final set is **36**, not
35: 8 `write_text` + 4 `governed_path` + 9 `uncertain_outcome` + 10 `enforcement` + 4 `resources`
+ 1 `isolation`.

**What changed.** Each tracked path now emits exactly one JSONL record, `verified` or
`reduced`, through the crate-local helpers in
`crates/orxnud-capability/src/tests/coverage.rs`,
`crates/orxnud-daemon/tests/support/coverage.rs` and
`crates/orxnud-platform-sandbox/tests/support/coverage.rs`. Every tracked test begins by
entering `coverage::scope(SUITE)`; the returned guard is held for the test body. When
recording is enabled, the scope derives the **full** harness-assigned identity — not its
last `::` component — from nextest's per-process `NEXTEST_BINARY_ID` and
`NEXTEST_TEST_NAME`; both are required, and a missing, partial, or malformed pair panics.
It strips the registered suite prefix and the `v46` grouping segment and records the exact
full ID in a thread-local. It does **not** accept a thread name as producer identity while
recording. Nextest assigns one identity to each test process, and worker threads inherit
those variables: a worker that deliberately enters `scope` therefore inherits the process
identity and cannot rename itself into another test's identity. The guard is `!Send` and
`!Sync`, so a test cannot move its own scope into a worker. `verified` and `reduced` require
an active scope and exact equality with the full claimed ID; a call with no scope, or with a
different test's ID, panics before the artifact is opened. The claimed ID is parsed at the
registered suite boundary, so nested modules are preserved: two real tests ending in the same
`::` component are distinct and cannot claim each other. This replaces the earlier
last-component check, which could not distinguish those tests and which accepted any worker
whose thread name ended in the target test's name.

The payload test now records only itself; the enforced test records its own path after its
final assertion. The tracked set and its 36 expected IDs are unchanged. `ORXNUD_TEST_COVERAGE`
names the artefact and `ORXNUD_COVERAGE_RUN` is the run token. With recording enabled, the
identity check is mandatory: an absent or partial nextest pair is a panic, not a silent skip.
Without `ORXNUD_TEST_COVERAGE`, an ordinary local `cargo test` may use the harness thread name
only to keep the source-level regressions runnable; that path writes no record and is not
provenance. A `reduced` record carries the reason (the missing cgroup controller, the absent
Tier-1 namespace, or the unavailable capability), so "skipped" is observable rather than
inferred from a green test. The helper panics if the artifact cannot be written, which makes a
lost record a test failure.

`scripts/test-coverage.py` checks the artifact: every expected ID must appear exactly once,
the run token must match, `reduced` must carry a reason, unknown tests, duplicate records and
malformed lines fail, and any missing expected path fails unless its whole suite was
explicitly excluded. It also scans only the six tracked test files, and only the expected
test bodies, for a tautology-shaped `assert!` and for a `return;` that has no coverage guard
before it. The checker cannot by itself prove who produced a record; it sees only the
artifact. The helper identity check is the producer-side guard, and
`scripts/test-coverage-provenance.sh` is the decisive evidence: G9 invokes it before the
suite. Its first step runs **each of the five** required producer-rejection tests by its
exact full path in a separate process and parses the runner's own output to require one start
and one pass of that exact name. One of the five is the named-worker regression that enters
`scope` and tries to mint another tracked test's record; the other four cover verified,
reduced, out-of-suite, and malformed claims. A renamed, removed, filtered-out, or ignored
test therefore fails the regression instead of silently shrinking it; the earlier combined
filter did not prove that every selected test had run. The step then runs the payload test
alone, requires exactly its own record, requires the checker to report the enforced-memory
path as missing even while the payload record is present, runs both tests, and requires each
to record itself. When nextest is unavailable, the provenance script runs one exact test per
process and supplies the runner-controlled `NEXTEST_*` identity itself; G9 does not fall back
to a whole-workspace `cargo test`, because that cannot supply per-test identity, and fails
closed instead. That fallback identity is explicitly runner-controlled, not nextest-assigned.
The shifted `ready_on` arguments in `uncertain_outcome` were corrected: each of its nine
tracked tests names itself, and the table diagnostic passes `None` and emits no tracked
record.

The producer guard is an in-process correctness check, not an unforgeable capability. While
recording, the identity is an environment contract: a test that deliberately calls
`coverage::scope` on a worker inherits the same process identity and may emit a record for
that **same** test; it cannot claim another test's ID, which the named-worker regression
pins. Any test with access to the artifact path can append directly, and code that can mutate
the process environment (for example through `unsafe` `std::env::set_var`) could forge the
pair; G4 keeps unsafe out of these crates, but this is not a security boundary. The
named-worker and unnamed-worker regressions cover ordinary cross-test spoofing, not malicious
test code. This row does not claim that one test cannot mint another's record in the face of
code written to defeat the guard, nor that nextest's variables are unforgeable by a runner or
child process.

**The tests that were wrong, not just quiet.** `isolation`'s socket test treated
`RESULT FAIL` as the pass condition and returned; the helper's `FAIL` line means it *bound* the
socket, so the old test skipped exactly the dangerous case. Its connect call also parsed
`127.0.0.1` with no port, which could panic rather than test reachability. It now requires a
result, records `reduced` if the helper could not bind, parses the reported port, and asserts that
the host cannot connect to `127.0.0.1:<port>` before recording `verified`.
`the_cgroup_probe_reports_something_either_way` replaced
`a.can_create || !a.can_create` with a second-probe stability assertion;
`pids_max_and_cpu_max_are_separate_capabilities` no longer returns silently on `if let Ok(...)`;
and `resources`' runner-availability assertion now includes `have.visibility`, because a host with
delegated controllers but no `bwrap` cannot apply them through that runner. The resource-test
container is exactly such a host, which is why the old assertion failed there for an environmental
reason rather than a code defect.

**Evidence.** Before the identity fix the capability named-worker attack failed `rc=100` and
wrote the target test's record as `verified`; after the fix the same test passed `rc=0` with an
empty artifact. The daemon and sandbox attacks also pass `rc=0` with empty artifacts. With
recording enabled and no nextest variables, the producer panics
(`coverage producer requires the nextest identity`) and creates no artifact; an ordinary
`cargo test` with recording disabled passes. After the final formatting and test changes,
`CI=true ./scripts/ci-gates.sh G9` ran **1982 tests: 1982 passed (2 leaky), 6 skipped**, with
`SUMMARY verified=36 reduced=0 not-exercised=0 missing=0`. After the DATA-006 and
RUSTSEC-2026-0386 and DATA-006 changes, the full gate rerun is **1991 tests, 1991
passed, 0 failed, 6 skipped**; the nextest leak count varied 1–2 between runs. An intermediate standalone G9 run
failed `orxnud-daemon::expiry::a_crash_after_expiry_and_before_reapproval_still_recovers`
with `EndpointExists("/tmp/orxnud-exp-239001-crash2/orxnud.sock")`; the focused test passed
immediately afterward, the stale `/tmp` fixture directory was removed, and the next G9 run
was green. That failure is not evidence about the identity change. **Follow-up, same date:**
the fixture name was `orxnud-exp-<pid>-<tag>`, so a crashed run that left an endpoint behind
was indistinguishable from a later run whose process id was reused; the helper now includes
a timestamp and a process-local counter in the path, and the expiry suite ran **12/12** with
the stale directory absent. The exact original collision was not reproduced in a separate
process, so this is a removed collision class rather than a reconstructed root-cause trace. The leak count is nextest process-leak
accounting, varies with the run, and is not a test failure. The provenance regression ran
first and printed all five required producer-test lines, then
`the_payload_is_constrained_before_it_executes_work=verified`,
`checker correctly reported the enforced-memory path as missing`, and both governed paths
verified in the complete two-test run; its nextest-mode exit code was `0`. The same script was
run with `cargo-nextest` removed from `PATH`: the one-exact-test-per-process fallback also
exited `0` with both records verified. Invoking G9 in that same no-nextest environment failed
closed with `cargo-nextest is not installed`; it did not run a whole-workspace `cargo test`.
The full G9 run also covers the eight `write_text` records and the duplicate-final-component
regressions in `uncertain_outcome` and `enforcement`; no separate focused rerun of those is
claimed for this follow-up. `python3 scripts/gate-selftest.py` reports **all 144
boundary-gate self-tests pass**, including
the thirteen coverage cases. The full `CI=true ./scripts/ci-gates.sh` run passed G1-G7, G9,
G10, G13-G17 and skipped G12. At that point **G8 and G11 failed on RUSTSEC-2026-0385**,
published 2026-10-23 against `ctutils 0.4.2` (reached through `secret-service`), whose
published fix is `ctutils >= 0.4.4`; `Cargo.lock` was protected by that task, so it was not
changed. **Follow-up, same date (A-025):** the audit-remediation task authorises a narrow
lockfile update, `ctutils` was updated to `0.4.4`, and G8/G11 now pass. The full gate suite
is green except the deliberately skipped G12.

**Mutation evidence.** This correction round did **not** run `scripts/mutate.sh` or an
isolated-copy mutant campaign. The earlier round's mutation counts are historical and are not
restated as current evidence. No mutation claim is made for the new full-identity,
named-worker, unnamed-worker, or duplicate-final-component guards.

**Not claimed.** There was no incapable host available to run G9 end-to-end and observe the
`reduced` summary; the corrected labels were verified by source inspection, the focused capable
run, and checker fixtures, not by an incapable-host run. The hosted `resource-enforcement` job
has not run on GitHub, its `--privileged --cgroupns=host` environment is not evidence about the
unprivileged Tier-1 sandbox, and `./scripts/run-resource-tests.sh` was not rerun in this round.
The producer identity check now depends on nextest setting `NEXTEST_BINARY_ID` and
`NEXTEST_TEST_NAME` for the test process; while recording, an absent or partial pair is refused
rather than accepted as a guess. The local `cargo test` thread-name path exists only when
recording is disabled and writes nothing. The guard is not an unforgeable capability: a test
that deliberately calls `coverage::scope` on a worker inherits the same process identity and can
still emit a record for that same test; any test with the artifact path can append directly; and
a test capable of mutating its process environment can forge the pair. The named and unnamed
worker regressions cover ordinary cross-test spoofing, not malicious in-process test code. The
source scanner is deliberately narrow: it recognises the shapes in the six tracked files and
does not prove that no other vacuous path exists.
`the_table_has_an_end_to_end_producer_for_every_row_that_can_have_one` remains a documentation-only
diagnostic and records no outcome; it is disclosed rather than counted as verified.
`the_environment_is_reported_explicitly` is likewise diagnostic. TEST-001 is corrected and gated
for the paths above; it is not a claim that every test in the workspace has been proved
non-vacuous. The RUSTSEC-2026-0385 gate failure was not caused by this remediation; it was
cleared separately in A-025.

| | |
|---|---|
| **event** | any change to `scripts/test-coverage.py`, `scripts/test-coverage-provenance.sh`, the G9 coverage block in `scripts/ci-gates.sh`, any of the three test coverage helpers, the tracked test list, or a guard that currently records `reduced`; and any change to `scripts/run-resource-tests.sh` or the `resource-enforcement` workflow job |
| **date** | 2026-10-23 |
| **severity** | **High, for evidentiary integrity rather than runtime behaviour.** A green suite that skipped every assertion produced a false safety claim, and the sandbox is the boundary that claim is about. The direct effect was on test evidence, not on the daemon's execution path; the reduced record makes the gap visible without pretending it is enforcement. |

### A-025 — RUSTSEC-2026-0385 cleared, and the expiry fixture no longer reuses a crashed run's path

**What changed.** Two release-hygiene defects that were outside TEST-001's identity change
were corrected in the same remediation task.

1. **`ctutils` 0.4.2 → 0.4.4.** RUSTSEC-2026-0385 was published against 0.4.2 on 2026-10-23;
   the advisory's fix is 0.4.4. The dependency reaches the tree through
   `secret-service` (G8/G11). `cargo update -p ctutils --precise 0.4.4` changed exactly the
   `ctutils` version and checksum in `Cargo.lock`; no manifest edit was needed. `cargo tree -i
   ctutils --locked` resolved `ctutils v0.4.4` with the same reverse path. G8 and G11 were run
   after the update and both passed; their earlier red status is historical, not current.
2. **The expiry fixture path.** `crates/orxnud-daemon/tests/expiry.rs` used
   `orxnud-exp-<pid>-<tag>`. A crashed run could leave an endpoint there, and a later process
   that reused that pid could be refused with `EndpointExists` before the test began. The
   helper now appends a timestamp and a process-local counter, so a path is not reused across
   runs or callers. The stale `/tmp` directory from the observed failure was removed; the
   focused expiry suite ran **12 passed, 0 failed**.

**Verification after both changes.** `CI=true ./scripts/ci-gates.sh` completed with **exit 0**;
**1984 tests run: 1984 passed, 6 skipped**; coverage `verified=36 reduced=0
not-exercised=0 missing=0`; G1-G11 and G13-G17 passed, and G12 was skipped deliberately.
`cargo fmt --all -- --check`, `git diff --check`, and G6 (clippy with `-D warnings`) also
passed. The G11 run still reports the three **unmaintained** warnings for `zbus_names`,
`zvariant` and `zvariant_derive`; they are allowed warnings, not vulnerabilities.

**2026-10-24 amendment: the crash helper now awaits its aborted task.** A later expiry run
failed in `bind_owned` with `a stale endpoint could not be removed: No such file or directory`.
The header claimed a pid collision, but inspection showed the two pids were the same process:
the helper `Serving::crash` called `self.task.abort()` and returned without awaiting the
aborted serve task, so its endpoint-release guard could unlink the path concurrently with the
next `Serving::start`. `crash` now calls `self.task.abort()` followed by
`let _ = self.task.await;`, which drops the serve future and its endpoint guard before the
next bind. The focused expiry suite ran **12 passed, 0 failed** after the change, and the
final full gate runs all 12 expiry tests green. The separate `bind_owned` hardening for a
non-socket path is recorded under PLAT-011; this amendment is the fixture race only.

**Not claimed.** The lockfile change was not mutation-tested: there is no behaviour to mutate,
and the property is the advisory database's. The expiry collision was not reproduced with a
controlled pid-reusing process; the test change removes the shared-name collision class. No
multi-process snapshot/expiry stress run was added. The `crash` race was diagnosed from the
observed failure and the test source, not from a controlled replay that forces the exact
interleaving; the regression is the existing expiry suite running without the failure.

| | |
|---|---|
| **event** | any change to the `ctutils`/`secret-service` dependency path, G8/G11, or the expiry suite's temporary-directory helper |
| **date** | 2026-10-23 |
| **severity** | **Medium for release hygiene, Low for runtime behaviour.** The advisory blocked the supply-chain gates; the expiry issue could turn an unrelated stale `/tmp` file into a failed test run, obscuring the evidence the test exists to provide. |

### A-026 — Snapshot publication now flushes the file and its parent directory (DATA-005)

**What changed.** `Backup::take` verified the staged snapshot and then renamed it into place
without flushing either the file or the parent directory, so the rename could be durable
before the bytes it named. `take_into` now calls `crate::recovery::fsync_file(dst_path)`
after `verify_against_source` and before `publish`; `take` now flushes the parent directory
after `publish` with `parent_dir_of` and `fsync_dir`. The ordering is the same file-then-
directory protocol recovery already used, not a second convention.

**Evidence.** `backup::tests::a_published_snapshot_flushes_the_file_then_the_parent_directory`
asserts the recorded order: one `fsync_file` on the `.staging-` path before one `fsync_dir`
on the parent. Focused run: **1 passed**. Removing the file-flush line makes the test fail
at `the staged snapshot was never flushed` (**mutation caught**), and restoring it makes the
test pass. `cargo test -p orxnud-store --lib` then ran **363 passed, 0 failed, 1 ignored**
across repeated runs. One earlier full-suite run failed in the unrelated
`recovery::scenarios::a_failure_immediately_after_publishing_the_intent_is_rolled_forward_on_the_next_open`
with a transient `Ownership::Conflicted`; it did not reproduce in six further runs or when
that test ran alone, and is recorded here rather than treated as green evidence.

**Not claimed.** The directory flush is Unix-only in effect: `fsync_dir` is a no-op on
Windows, so snapshot directory durability is not claimed there. This entry does not close
the wider S-11/F-26/F-26b/F-26c/S-30/S-31 restore-drain, alias-identity, or adoption
questions; it closes DATA-005's file-and-parent flush only. No multi-process snapshot race
or crash-injection run was added.

| | |
|---|---|
| **event** | any change to `Backup::take`/`take_into`, snapshot publication ordering, `fsync_file`/`fsync_dir`, or the snapshot durability test |
| **date** | 2026-10-23 |
| **severity** | **Medium.** A snapshot that exists by name but not by content is a false backup; the failure is silent and only appears after the crash the snapshot exists to survive. |

### A-027 — schema history is validated as a history, not as a maximum (DATA-001, DATA-002)

**What changed.** `MigrationRunner::applied_version` used to return
`COALESCE(MAX(version), 0)`. That made `schema_meta` containing `1, 2, 14` look
current, so a migration skipped versions 3..13 and opened a database without their
tables; it also treated a version 15 database as current on a binary whose highest
migration is 14. The reader now requires a contiguous history starting at 1 and
refuses a maximum above `CURRENT_VERSION`. `migrate_ephemeral` validates before
writing the provenance identity, not only inside the first migration transaction.

**Evidence.** `migration::tests::a_gapped_schema_history_is_refused_rather_than_treated_as_current`
stages `1, 2, 14` and asserts a refusal plus unchanged `schema_meta`;
`migration::tests::a_newer_schema_version_is_refused_rather_than_silently_accepted`
stages `1..=15` and asserts the refusal. Each test fails against the old
maximum-only reader. Both checks were mutation-tested in place: replacing the gap
predicate or the newer-version predicate with `false` makes its test fail with
`Ok([])` (both caught); restoring the code makes them pass. After the correction
`cargo test -p orxnud-store --lib` reported **365 passed, 0 failed, 1 ignored**.

**Not claimed.** The check validates the version rows, not that every table or
constraint those versions declare is present; a database with a contiguous history
and a missing table is still outside this guard. It does not validate migration names
or timestamps. It was not exercised against a multi-process upgrade, and it adds no
new snapshot or recovery behaviour. `applied_version` is still public, so a direct
caller now receives these refusals rather than a maximum.

| | |
|---|---|
| **event** | any change to `applied_version`/`applied_version_on`, the meaning of `schema_meta`, `CURRENT_VERSION`, or the migration list's numbering |
| **date** | 2026-10-23 |
| **severity** | **High for DATA-001, Medium for DATA-002.** The first silently opens a structurally incomplete database; the second silently opens a schema this binary was never written to understand. Both refusals are fail-closed and happen before a snapshot is used or a migration statement runs. |

### A-028 — cancellation no longer hides an unresolved effect (CONC-003)

**What changed.** `TaskRepository::request_cancel` treated cancellation as an
unconditional terminal transition. A task that had reserved an effect but crashed before
recording its outcome could therefore be cancelled, and `recover()` — which visits only
running, leased tasks — would never see the `pending` row again. The effect might already
have happened and nothing durable would force anyone to decide. Cancellation now checks
for any `pending` effect for the task before it records the request and refuses with
`EffectOutcomeUnresolved`. The guard is whole-task, not current-attempt: cancellation ends
every attempt. Once the effect is resolved (`observed`, `unknown`, or `not-performed`),
cancellation proceeds.

**Evidence.** `task_repo::tests::cancelling_a_task_with_a_pending_effect_is_refused_and_leaves_it_running`
claims a task, reserves a non-idempotent effect, attempts cancellation, and asserts the
refusal plus observable state: still `running`, lease still held, no
`cancel_requested_at_ms`, and neither `cancel-requested` nor `cancelled` in the event
stream. It then resolves the effect as `unknown` and proves cancellation succeeds. The
test fails against the unguarded implementation (`request_cancel` returns `Ok`), and
removing the new guard makes it fail again (mutation caught); restoring it passes.

**Not claimed.** This blocks the cancellation route only; it does not adjudicate the
effect, does not add a CLI/UX for resolution, and does not change `recover()`'s predicate.
A stale `pending` row from an earlier attempt also blocks cancellation, deliberately,
because cancellation would otherwise end the task with that row unresolved. No
multi-process cancellation race or crash-restart campaign was added.

| | |
|---|---|
| **event** | any change to `request_cancel`, the effect ledger's `pending` semantics, `EffectStatus`, or the `EffectOutcomeUnresolved` mapping |
| **date** | 2026-10-23 |
| **severity** | **High.** The failure is silent: a task reports `cancelled` while a non-idempotent effect may exist and recovery has been told there is nothing to recover. |

### A-029 — RUSTSEC-2026-0386 cleared by the tokio patch release

**What changed.** G8 failed on the fresh full-gate run against `tokio 1.53.1`:
RUSTSEC-2026-0386 says the safe `AsyncFd` constructors accept any `AsRawFd`, so safe code
can register an arbitrary or closed descriptor and obtain a use-after-free window. The
advisory's fixed releases are `>=1.51.6, <1.52.0` or `>=1.53.3`. The workspace requirement
was raised from `1.53.1` to `1.53.3`. The `Cargo.lock` change moves the `tokio` entry and
also changes four `windows-sys` edges (`errno`, `rustix`, `tempfile`, `winapi-util`) from
`0.61.2` to `0.52.0`; both `windows-sys` package versions remain in the lock. The exact
command that produced the edge re-resolution is not recorded here, and no explanation for
it is asserted.
`cargo check --workspace --locked` passed, and `cargo deny check` now reports
`advisories ok, bans ok, licenses ok, sources ok`. The subsequent full gate run
(2026-10-24, after the later write-helper, endpoint-file and PLAT-007 probe tests) passed:
**1997 tests run, 1997 passed, 0 failed, 6 skipped**; the nextest leak count varied 1–2
between runs, and G12 is the only skipped
gate, and the only remaining advisory output is the three allowed `zbus`-family
`unmaintained` warnings.

**Not claimed.** This is a dependency update, not a behavioural proof about every
`AsyncFd` use in the tree; the advisory is cleared by the vendor's fixed release. The
lockfile change was not mutation-tested (there is no behaviour to mutate). No other
advisory was re-evaluated, and the three unmaintained warnings for `zbus_names`,
`zvariant`, and `zvariant_derive` remain allowed warnings rather than vulnerabilities.

| | |
|---|---|
| **event** | any change to the `tokio` requirement, `Cargo.lock`, `deny.toml`, or the G8 advisory policy |
| **date** | 2026-10-23 |
| **severity** | **High for the advisory, Low for the change.** The advisory describes a use-after-free in safe `AsyncFd` construction; the fix is the upstream patch release. |

### A-030 — `Pragma::verify` now reads back all five settings

**What changed.** `Pragma::verify` read back `journal_mode`, `synchronous`, and
`foreign_keys`; it now also reads back `busy_timeout` and `cache_size`, matching the
module header's claim that every pragma is applied and then verified. The comparison is
exact, including the sign of `cache_size` (negative means KiB rather than pages), so a
silent unit change is refused rather than accepted as a different number.

**Why it matters.** `busy_timeout` is the pragma whose silent failure turns ordinary
startup contention into `database is locked`; `cache_size` bounds memory and its negative
unit is easy to lose. Neither is persistent across connections, so a fresh connection must
apply the set before verifying it. The concurrency test that previously reopened the
database and verified without applying was corrected: the journal mode is persistent, but
the two connection-local settings are not.

The misleading `durability.rs` comment was also corrected. It attributed foreign-key
enablement to rusqlite; the bundled `libsqlite3-sys` build passes
`-DSQLITE_DEFAULT_FOREIGN_KEYS=1`. The conclusion — that verification is load-bearing
because a caller can weaken a setting — is unchanged.

**Evidence.** New test
`pragma::tests::verify_reads_back_busy_timeout_and_cache_size_too` applies the in-memory
set, weakens `busy_timeout`, and requires a `Mismatch`; then restores it, weakens
`cache_size`, and requires the second `Mismatch`. `cargo test -p orxnud-store` is green:
**367 passed, 0 failed, 1 ignored** in the lib target and all integration targets passed.
Two separate mutations (removing the `busy_timeout` read-back, then the `cache_size`
read-back) each failed the regression at its matching assertion (`rc=101`); restoring each
made it pass.

**Not claimed.** This proves the verification code reads and compares the five values on
the connections where it is called. It does not make the two connection-local pragmas
persistent, and it does not add verification to a raw SQLite open that bypasses
`Pragma::apply`.

| | |
|---|---|
| **event** | any change to `Pragma::statements`, `Pragma::apply`, `Pragma::verify`, or the pragma defaults |
| **date** | 2026-10-23 |
| **severity** | **Low.** The prior three-of-five check left two startup/memory settings unverified; no exploitation path is claimed. |

### A-031 — an approved action carries the logical step, not the attempt

**What changed.** `execute_proposal` rebuilt the inert `ActionRequest` with
`proposal.attempt_no` in the `step` field. That made a retried step advertise a different
step to both the capability-facing `DispatchView` and the policy's correlation label
(`task#step`). A new `action_from_proposal` helper now uses `proposal.step_no`, which is
the durable logical step; the attempt number remains available where it belongs, in the
approval/effect identity.

**Evidence.** New test
`runtime::tests::read_retention_gate::the_action_step_is_the_logical_step_not_the_attempt`
builds a proposal with `step_no = 7` and `attempt_no = 3` and requires the rebuilt action
to carry `step = 7`. Mutating the helper back to `attempt_no` fails the test (`left: 3,
right: 7`, `rc=101`); restoring it passes.

**Not claimed.** This does not change the wire protocol, the approval digest, the effect
lease, or the proposal JSON. It corrects which internal field is placed in
`ActionRequest.step`; no end-to-end retry-with-attempt-two test was added, so the
remaining evidence is the focused unit test plus the existing continuation suite.

| | |
|---|---|
| **event** | any change to `action_from_proposal`, `execute_proposal`'s proposal-to-action mapping, or the `ActionRequest.step` meaning |
| **date** | 2026-10-23 |
| **severity** | **Low–Medium.** The field feeds the capability-visible step and the human correlation label; it is not authority and does not by itself admit an unapproved action. |

### A-032 — the developer sandbox lanes name real tests again

**What changed.** `scripts/run-sandbox-tests.sh --host` selected three
`orxnud-capability --test` targets that do not exist (`governed_path`, `read_text_real`,
`write_text`): they are modules inside `src/tests/`, not integration binaries. The script
now uses the same nextest `-E test(suites::…)` filters as
`run-sandbox-tests-inner.sh` and the CI gate. `scripts/run-resource-tests.sh` still
carried its stale `orxnud-capability --test governed_path` line; A-034 removes it and
repairs that lane.

**Guard.** New `scripts/check-test-selectors.sh` reads the lane scripts and asks nextest
whether every `--test` target exists and every `-E` filter selects at least one test. G9
runs it before the suite. The acceptance criterion is a check, not a one-time correction,
because a stale selector fails before the first test and an empty filter is a green lane
that proves nothing.

**Evidence.** `./scripts/check-test-selectors.sh` → `test selectors: all lane targets and
filters resolve`. Mutating `--test isolation` to `--test does_not_exist` failed it
(`orxnud-platform-sandbox has no --test target does_not_exist`); mutating
`test(suites::governed_path)` to a nonexistent module failed it (`filter selects no tests
in orxnud-capability`). Restoring both returned exit 0. The three capability filters
list 69 selected tests through `cargo nextest list`.

**Not claimed.** This repair was not exercised inside the Docker container lane; the
`--host` lane's individual suites were not run in this batch. What is proven is that every
selector resolves and that the guard fails on both stale forms.

### A-033 — the source classifier's self-tests run in the gate

**What changed.** `scripts/rustscan.py` carries the lexer that G3 and G4 classify source
with, and its `_selftest()` (raw strings, comments, char-vs-lifetime, `cfg` predicates,
test-only stripping) previously ran in no CI lane. G13 now executes it before
`gate-selftest.py`, so a broken classifier is reported as a classifier failure rather than
as fixtures that disagree with the gate.

**Evidence.** `python3 scripts/rustscan.py` → `rustscan self-tests: all passed`.
Injecting `failures.append("intentional mutation")` into `_selftest()` made
`scripts/ci-gates.sh G13` fail with `FAIL intentional mutation` and
`the source classifier's own self-tests failed` (`rc=1`); restoring it returned G13 to
green, including all 144 boundary-gate self-tests.

**Not claimed.** This adds no new lexer cases and does not close TEST-004/V-96: the
literal-path aliasing bypass in G3 remains open and is tracked separately. It only makes
the classifier's existing self-tests part of a lane that runs.

### A-034 — the delegated resource lane runs nextest and fails closed on missing evidence

**What changed.** `scripts/run-resource-tests.sh` enabled the coverage producer and then
ran ordinary `cargo test`. The producer requires nextest's per-process identity, so the
lane panicked before any resource assertion could be evidence. The script also carried a
`--test governed_path` selector for a Cargo target that no longer exists. The lane now:

- installs pinned cargo-nextest **0.9.146** with `scripts/install-nextest-verified.sh`
  into a throwaway directory **inside the constrained container**;
- lists `orxnud-platform-sandbox --test resources` and fails before the run if the target
  is absent;
- runs `cargo nextest run -p orxnud-platform-sandbox --test resources --no-capture`;
- validates the fresh artifact with `scripts/test-coverage.py check --suite
  orxnud-platform-sandbox::resources --require-verified`, so a missing, reduced, duplicate,
  malformed, wrong-run, or zero-record artifact fails;
- removes the artifact and installer directory through an `EXIT` trap.

The stale `governed_path` selector is removed. That suite is an in-crate lib module, and
its executing tests need `bwrap` and the hostile-helper test binary, neither of which this
resource image provides; it is run by G9 and the sandbox lane.

**Evidence.** `./scripts/run-resource-tests.sh` → exit 0, **9 tests run, 9 passed, 0
skipped**, `SUMMARY verified=4 reduced=0 not-exercised=0 missing=0`, and
`coverage: all 4 expected paths verified`. Re-ran on 2026-10-24 with the same result; the daemon expiry fixture change is recorded in
A-025. The pinned installer reported checksum
`682c21b777c333e96fd532e114d3a5a894e0729ab88d94c0a9f20f8419695428` and nextest 0.9.146.
No `target/resource-coverage-*.jsonl` artifact and no matching container remained.
`scripts/check-test-selectors.sh` → all lane targets and filters resolve;
`scripts/test-coverage-provenance.sh` → exit 0.

**Not claimed.** No hosted `resource-enforcement` run. This closes the runner/selector
defect, not V-46/V-52's wider end-to-end enforcement verdict. The container still obtains
the pinned Rust toolchain through `rustup` at run time; that is unchanged.

| | |
|---|---|
| **event** | any change to `scripts/run-resource-tests.sh`, `scripts/install-nextest-verified.sh`, the resource coverage expected set, or the `resource-enforcement` workflow job |
| **date** | 2026-10-24 |
| **severity** | **High for evidentiary integrity, not runtime behaviour.** The lane previously could not run its own guarded assertions, and a green result would have been impossible rather than meaningful. |

### A-035 — RUSTSEC-2026-0486 remediated: `rustix 1.1.5 -> 1.1.6`, and G8 is clean again

**This closes the `rustix` advisory and nothing else.** No finding closed, no threat model
narrowed, no dependency chain was migrated: **F-26c remains OPEN** (the residual TOCTOU
window and the remaining Windows limitations), **F-26b/S-30 remain OPEN**, **S-11 remains
OPEN**, **S-31 remains implemented but not complete**, and **F-26 remains OPEN**. Nothing
here is a release-readiness claim.

**The advisory.** **RUSTSEC-2026-0486**, package `rustix`, type `INFO`/`Unsound`,
reported 2026-10-27 and issued 2026-11-11. Patched `>=1.1.6`; unaffected `<1.0.0`. The
extended-attribute functions in `rustix::fs` (`fgetxattr`, `flistxattr`, `getxattr`,
`lgetxattr`, `listxattr`, `llistxattr`) write into a `Buffer` and then mark as many bytes
initialized as the system call reported. With a zero-length buffer the kernel treats the
call as a size query: it writes nothing and returns the size of the attribute value or of
the name list. rustix still marked that many bytes initialized, so passing a `Vec` whose
length equals its capacity through `spare_capacity` set the length past the capacity over
memory that was never written — undefined behaviour reachable from safe Rust code. From
1.1.6 these functions return an empty result for a zero-length buffer and new
`*_query` functions return the size.

**Why this is the G8 blocker, and what is not.** G8 runs `cargo deny check licenses` and
`cargo deny check bans sources advisories`; G11 runs `cargo audit`. The failure that made
G8 red was `advisories FAILED, bans ok, sources ok` with `error[unsound]` for
RUSTSEC-2026-0486 against `rustix 1.1.5`. Under `deny.toml`'s `[advisories] version = 2`,
cargo-deny treats an **unsound** advisory as an **error**, so it failed the gate. The other
four findings the scanners print — `async-executor 1.14.0` yanked, and `zbus_names`
4.3.4 / `zvariant` 5.15.0 / `zvariant_derive` 5.15.0 unmaintained — are **warnings**, not
failures: `yanked = "warn"` and `unmaintained = "workspace"`, and all three unmaintained
crates are transitive. They did not cause the failure and are **not** addressed here. The
yanked `async-executor` was subsequently remediated separately, in **A-037**; the three
unmaintained crates remain open.

**The fix, and why no manifest changed.** `Cargo.toml` declares
`rustix = { version = "1.1.5", features = ["pty"] }`, a caret requirement of
`>=1.1.5, <2.0.0`, so 1.1.6 is already inside the permitted range. The resolution was a
**lockfile-only** targeted update:

```
cargo update -p rustix --precise 1.1.6
```

**The exact lockfile delta — twelve changed lines, in six pairs: the rustix
version, the rustix checksum, and four `windows-sys` dependency edges
(explained below).**

```
-name = "rustix"
-version = "1.1.5"
+version = "1.1.6"
-checksum = "891efababe418670775f199f0d233d84843c227a0949a883ce15b37c78d6629d"
+checksum = "e5e76742e5294153d4dde1207dbec5bdd81eef6fabdc0d2118babadabfd858aa"
```

The new checksum was verified against the crates.io index entry for rustix 1.1.6, and
**1.1.6 is not yanked** in that index. The package set is unchanged at **276 packages**:
exactly one `(name, version)` pair changed, no package was added or removed, and no other
checksum changed.

**The `windows-sys` edge changes, and why they happen.** Four packages (`errno`, `rustix`,
`tempfile`, `winapi-util`) move from the `windows-sys 0.61.2` node to the `0.52.0`
node. This is a consequence of the resolver re-resolving the `windows-sys` subgraph, not a
requirement change: rustix 1.1.6 declares the same `windows-sys >=0.52, <0.62` with the
same features as 1.1.5, and every affected crate declares a range that 0.52.0 satisfies.
`ring 0.17.14` pins `windows-sys` to exactly `0.52` for `aarch64-windows`, so a 0.52.0
node must exist; the resolver reuses it rather than opening a third. The result is
deterministic: three consecutive runs from a clean lockfile produced the same delta.

Both nodes remain in the graph and both remain consumed — 0.52.0 by
`errno`/`rustix`/`tempfile`/`winapi-util`/`ring`, 0.61.2 by `mio`/`tokio`/`zbus` and
others. The windows-sys API surface rustix uses is byte-identical between 1.1.5 and 1.1.6
(the same `windows_sys::Win32::…` import set), and every module and symbol it imports —
`Win32::Networking::WinSock`, `Win32::Foundation`, `SOCKET`, `FD_SET`, `WSACleanup`,
`WSAGetLastError`, `WSAStartup`, `WSADATA` — is present in windows-sys 0.52.0.

**One visible consequence, recorded rather than hidden.** cargo-deny now **reports** the
`windows-sys` duplicate, which it did not before. The duplication is **not new** — the
lockfile had two `windows-sys` entries before this change as well — but previously the
0.52.0 node was reachable only through `ring`, whose `windows-sys` dependency is
target-specific to `aarch64-windows`, so cargo-deny's duplicate check did not see it. It is
a **warning** under `multiple-versions = "warn"`, not an error, and G8 still passes. It is
**not** entered in the `[bans] skip` list, because that list is for duplicates that have
been *reviewed and kept* with a stated reason, and this one has not been reviewed that
way.

**Reachability, assessed rather than assumed.** The advisory's precondition is a call with
a zero-length buffer. **OpenRayNux calls none of the affected functions itself**: no crate
in this repository references `getxattr`, `listxattr`, `fgetxattr`, `lgetxattr`,
`llistxattr` or `flistxattr`. The rustix `fs` feature that carries them **is** enabled in
the resolved graph, through `async-io`, so the functions are compiled in and the defect is
present in the binary. Whether any path reaches it is a property of the crates that use
rustix, not of this repository.

The bump was made anyway, for the reason this register used for the four `rustls 0.23.45`
advisories and for **A-015**: the fix is a patch release inside an already-permitted
range, it costs nothing, and "no advisory is currently reachable" would be a statement
about today's call graph rather than a property that survives someone changing a
dependency.

**Gate evidence, measured with the CI-pinned tools** (`cargo-deny 0.20.2`,
`cargo-audit 0.22.2`, `rustc 1.98.1`):

| Gate | Command | Before | After |
|---|---|---|---|
| G8 (licences) | `cargo deny check licenses` | exit 0 | exit 0 — `licenses ok` |
| G8 (supply chain) | `cargo deny check bans sources advisories` | **exit 1** — `advisories FAILED, bans ok, sources ok`, RUSTSEC-2026-0486 | **exit 0** — `advisories ok, bans ok, sources ok` |
| G11 | `cargo audit` | exit 0 — 4 allowed warnings, 0 vulnerabilities | exit 0 — 4 allowed warnings, 0 vulnerabilities |
| G9 | `cargo nextest run --workspace` (scope is host-dependent, see below) | 1884 run, 1884 passed, 116 skipped on a hosted runner | **1884 run, 1884 passed, 116 skipped** on the hosted runner; **2040 run, 2040 passed, 6 skipped** locally |

`./scripts/ci-gates.sh` passes with G8 among the gates (G12 skips with its loud message,
as it always does without a release tag). RUSTSEC-2026-0486 appears **zero** times in
`cargo deny check advisories` and zero times in `cargo audit --json`.

**The two G9 figures are different scopes, not a discrepancy.** G9 asks the host whether
it can isolate and follows the answer: on a hosted runner that cannot, the sandbox-evidence
binaries are excluded with a stated reason and 1884 tests run; on a host that can, all
2040 run. The hosted figure is the CI one, and both were measured on this change.

**What was deliberately not done.** No advisory exception was added: `deny.toml`'s
`ignore = []` is untouched and must stay empty, because an advisory id added there hides a
finding instead of fixing it. No gate was weakened. The `keyring`/`secret-service`/`zbus`
subtree was **not** migrated — the three unmaintained zbus-family crates are
separate work with their own compatibility assessment, and silencing them would need that
assessment. (The yanked `async-executor` was addressed separately, in **A-037**.) No manifest
was edited.

**Not claimed.** No Windows validation was performed by this work; the windows-sys analysis
above is a source-level inspection of the API surface rustix uses, not a Windows build.
CI's `windows-2025` lane is the authority for the Windows build and runs it. The yanked
and unmaintained findings remain. The two "leaky" sandbox tests are unrelated to this work
and were not introduced by it. **No release-readiness is claimed.**

| | |
|---|---|
| **event** | any change to `rustix` in any manifest or to `Cargo.lock`; and any change to `deny.toml`'s `[advisories]` policy |
| **date** | 2026-11-13 |
| **severity** | **High for the advisory itself, Medium for the process.** The advisory is a real undefined-behaviour defect in a crate that is compiled into the binary. The process failure was that G8 was red for a week and repeatedly described as "a known baseline failure" without a prioritised remediation phase being opened; it should have been opened when the advisory was issued on 2026-11-11. |

### A-036 — the advisory policy and the G11 report said things the tools did not do

**This corrects two statements about the gates. It changes no gate's behaviour.** No
advisory was silenced, no gate was weakened, no dependency changed, and no finding closed:
**F-26c remains OPEN**, **F-26b/S-30 remain OPEN**, **S-11 remains OPEN**, **S-31 remains
implemented but not complete**, and **F-26 remains OPEN**. The `rustix` remediation is
recorded separately in **A-035**; nothing here depends on it.

**The first statement: `deny.toml` said advisories do not fail the build.** The
`[advisories]` comment read "Report advisories without failing the build ... Set back to
'deny' once there is a shipped artifact to protect", over `version = 2` and
`ignore = []`. **That was not what the file did.** Under `version = 2`, cargo-deny treats the
**vulnerability** and **unsound** classes as **errors** and the build fails. Both were
measured, not inferred: RUSTSEC-2026-0382 (`rustls-webpki 0.103.15`) reports
`error[vulnerability]` and fails the gate, and RUSTSEC-2026-0486 (`rustix 1.1.5`) reports
`error[unsound]` and failed G8 on 2026-11-12 with `advisories FAILED, bans ok, sources
ok`. The comment described a policy the file did not implement, and it described it in the
direction that made the gate look weaker than it is.

The comment now states, per class, what the configuration does — **vulnerability is an
error**, **unsound is an error**, **yanked is a warning** (`yanked = "warn"`),
**transitive-unmaintained is a warning** (`unmaintained = "workspace"`) — and records that
`ignore = []` is deliberate: an advisory id added there hides a finding instead of fixing
it. It also states what a yank is and is not: the publisher asking Cargo not to select
that version in *new* resolution, which deletes nothing and leaves an existing lockfile
resolving to it, so a yanked version can sit in a lockfile indefinitely and the yank is
not on its own evidence that the version is free of defects. The **policy itself is
untouched**: `version = 2`, `ignore = []`, `yanked = "warn"` and `unmaintained =
"workspace"` are exactly as they were, and no advisory id was added. The gate is exactly as
strict as it was. Only the description of it changed, and it now matches the tool.
(That description names a yanked version as a warning-class finding. A later change moved
this repository off the yanked `async-executor` version — see **A-037** — but the *policy*
`yanked = "warn"` is unchanged, and the reasoning above about what a yank does and does not
establish still applies to any yanked version that appears in future.)

**The second statement: G11 reported "no known advisory" while reporting four findings.**
The success message read `cargo audit: no known advisory`. `cargo audit` was printing four
warning-class findings — `async-executor` 1.14.0 yanked, and `zbus_names` 4.3.4 /
`zvariant` 5.15.0 / `zvariant_derive` 5.15.0 unmaintained — and exiting 0, because
`cargo audit` is **not** passed `--deny warnings`. That is a real difference between the two
gates, not an accident: **G8 applies the cargo-deny policy, G11 reports.** The message did
not say so, so a green G11 read as "nothing was found" when four findings had been printed
on the same line above it.

G11 now counts the warning-class findings from `cargo audit --json` and reports them
alongside the pass. **The gate still does not fail on them** — making it fail would be a
policy change, and this is a reporting change — but the line a reader sees now says what was
measured.

**Evidence.** `cargo audit --json` on this tree reports `vulnerabilities: 0` and
`warnings: {unmaintained: 3, yanked: 1}`. G11 now prints:

```
cargo audit: 4 warning-class finding(s) (unmaintained, unsound or yanked); these are
warnings, not failures -- see the deny.toml [advisories] policy
ok    cargo audit: no known vulnerability
```

**That evidence was false when it was written, and the gate was wrong with it.** The
paragraph above claimed that a report of `warnings: {unmaintained: 3, yanked: 1}` is counted and
reported. The first implementation of the shape check required an advisory id of **every**
warning entry, and a yanked finding has no advisory: cargo-audit 0.22.2 reports it as
`{"kind": "yanked", "package": {…}, "advisory": null}`, because the crate is the finding rather
than an advisory about it. So the gate read the tree's own report as unreadable, failed closed
on it, and could not pass on any tree that still carries a yanked version — which is this one,
until **A-037** removes `async-executor` 1.14.0. The self-tests did not catch it either,
because the fixture they used gave the yanked entry an advisory id
(`{"kind": "yanked", "advisory": {"id": "RUSTSEC-2026-0380"}}`), a shape cargo-audit never
emits. Twenty-one cases, a mutation check and a live measurement had all been run against a
fiction.

It was found by **running the gate**, not by reading it. The layer application script runs
`CI=true ./scripts/ci-gates.sh` over the tree it is about to commit, and G11 refused that
tree with `cargo audit exited 0 but its report could not be read in full -- the result is
unknown, not clean` and an empty diagnostic: a readable report treated as an unreadable one.

**The rule now, and what it is based on.** Each warning entry is checked against the shape
its own kind has, measured on cargo-audit 0.22.2: an advisory-bearing warning (`unmaintained`,
`unsound`) names an advisory whose `id` is a non-empty string, and a **yanked** finding names
**no** advisory at all and must name the package and the version instead. The kind is branched
on **first**, so that each kind is held to its own shape rather than to whichever rule happens
to be reached first: branching on the advisory's presence instead would let a yanked entry
that carries an unexpected advisory id satisfy the *advisory* rule and pass without naming the
crate, which is not the shape a yanked finding has. An entry filed under a kind it does not
claim is malformed. Anything else fails closed, exactly as before. The gate is not weakened: a
report that cannot be read is still not a clean audit, and a report that says there are
vulnerabilities still fails whatever the exit code was.

The failure path was re-tested, not assumed, and **the first version of that claim was
wrong**. The register said a `cargo audit` that exits 0 but whose summary cannot be read
"reports that gap rather than claiming a clean result", and the code did the opposite: it
printed `ok cargo audit: no known vulnerability` and **passed the gate**. An unreadable
measurement was being reported as a clean audit. The paragraph above described an intention,
not the behaviour, and the behaviour is now the intention.

**What the failure path does now, and why the exit code alone is not the discriminator.**
`cargo audit` was measured against the pinned 0.22.2, and the result is not what the exit
code suggests:

| Condition | exit | stdout | stderr |
|---|---|---|---|
| Vulnerabilities found | 1 | the JSON report | — |
| **Advisory database unreachable** | **1** | **empty** | the error |
| Cargo.lock missing or malformed | 2 | empty | the error |

So exit 1 covers **both** "an advisory was found" and "the audit could not run", and
distinguishing exit 1 from exit 2 alone does not separate them. The discriminator is
**whether a valid JSON report came back**. The gate now:

* **valid report, vulnerabilities present** → fails, naming the advisory ids. This
  is checked **before** the process exit status, and it does not depend on it: a
  report that says there are vulnerabilities is a finding whatever the exit code
  was. An earlier version consulted the count only inside the non-zero branch, so
  a valid report containing findings with exit 0 fell through to the clean-audit
  message -- a second false green, found in review, with a regression case;
* **no report, or a report that cannot be read** → fails as an execution failure, and
  **shows the diagnostic** instead of discarding it;
* **valid report, no vulnerabilities** → passes, reporting the warning-class count.

The report's **shape** is checked rather than assumed, and the check is strict about the
**nested** data, not only the top-level types. Every finding must be an object naming an
advisory whose `id` is a non-empty string, and every warning kind must map to a list of entries
shaped the way that kind is shaped. A finding that is malformed cannot be named, and a warning
entry of the wrong type cannot be counted: both would otherwise turn into a plausible count and
a report that read as clean. A report whose `vulnerabilities` is missing, is not an object, or
does not carry a `list` — or whose `warnings` is not a mapping — would likewise read as "no
vulnerabilities" and "no warnings". An unreadable or wrongly-shaped report **fails closed**,
including at exit 0, where it used to pass with a clean-audit message.

**The gate cannot silently skip.** `have cargo-audit` failing means the audit never ran.
The gate then says so in one of **two** different messages, and both must be recognised:
the developer-mode skip prints `cargo-audit not installed`, and the strict-mode failure
prints `cargo-audit **is** not installed`. On a CI host the gate is strict, so a missing
cargo-audit is a FAILURE, and a self-test expecting a failure would pass for the wrong
reason. Every case therefore asserts that neither message appears, a dedicated case pins
the developer-mode skip, and a second pins the strict-mode failure.

Measured on a host where cargo-audit cannot be reached: **19 of the 19** cases that expect
a specific behaviour fail, in **both** modes -- the developer mode, where the gate skips,
and the strict mode, where it fails. No case passes on a skip, and each failure names that
the audit did not run. The two dedicated cases are exempt by design: they assert the two
messages themselves.

The missing-tool case reaches that state through a **controlled whitelist**: the `PATH` it
sets is a directory of symlinks to an explicit list of executables, and `cargo-audit` is
not among them. The system's own directories are not used, because a host with
`cargo-audit` installed under `/usr/bin` would otherwise still find it, and the case would
fail for an environmental reason instead of testing what it exists to test.

The counting uses the JSON form because its summary is countable; the human-readable form
prints the same findings but its summary line is not a stable interface.

**Evidence.** Twenty-nine cases in `scripts/gate-selftest.py` drive the **real** `gate_G11`
through `bash scripts/ci-gates.sh G11` with a fake `cargo audit` on `PATH` -- not a parallel
implementation of the gate -- covering the advisory path, the unreachable-database path, the
unreadable-lockfile path, the diagnostic being shown, a clean audit, **a valid report
containing vulnerabilities at exit 0**, **a deterministic three-warning count**, the
developer-mode skip, the strict-mode failure, and twelve fail-closed shapes: malformed
JSON, an empty report, a wrong `vulnerabilities`, a wrong `warnings`, a finding that is not an
object, a finding whose advisory is not an object, a finding whose advisory id is not a
string, a finding whose advisory id is empty, a warning kind that is not a list, a warning
entry that is not an object, a warning entry without an advisory id, and a finding that
cannot be read in full.

**Eight further cases pin the warning-shape rule**, in both directions. Three assert that the
shapes cargo-audit really emits are counted rather than rejected: a yanked finding that names
no advisory, the measured report of this tree (`warnings: {unmaintained: 3, yanked: 1}`, four
findings), and the three-warning fixture, whose yanked entry was corrected to the shape the
tool emits instead of the shape it was assumed to emit. Five assert that a malformed entry
still fails closed: a yanked finding that does not name the crate, a yanked finding that does
not name a version, an advisory-bearing kind that names a package but no advisory, a yanked
finding that carries an unexpected advisory id, and a yanked finding that carries both an
advisory and a package.

The last two were added after review found the gap they close: branching on the *presence of
an advisory* rather than on the *kind* let a yanked entry that carried an advisory id satisfy
the advisory rule and pass without naming the crate. The kind is branched on first, and both
directions of that gap are now pinned.

They are **mutation-checked**. Thirteen mutations were measured against these twenty-nine
cases, and every one was caught:

| Mutation | Cases that caught it |
|---|---|
| the old fail-open gate is restored | 23 |
| the nested warning validation is loosened to the top-level types | 8 |
| the yanked shape is rejected (the first implementation's rule) | 3 |
| the execution failure is no longer distinguished from an unreadable report | 2 |
| a yanked finding is accepted without naming the crate | 2 |
| the advisory-id type check is dropped | 2 |
| the kind is not branched on first (the advisory decides) | 2 |
| the diagnostic is swallowed | 1 |
| the vulnerability check is moved back inside the non-zero branch | 1 |
| the no-advisory shape is accepted for any kind | 1 |
| the kind match is dropped | 1 |
| the version check is dropped | 1 |
| a yanked finding may carry an advisory | 1 |

No mutation was missed. The boundary-gate self-test count is 181.

**What was deliberately not done.** `--deny warnings` was **not** added to G11. That would
make G11 fail on three unmaintained transitive crates and one yanked crate, which is a
**policy** decision about what should block a build — and it is the migration question
recorded as open work, not something to be settled by editing a gate. G8 was not weakened
and no advisory was ignored.

**Not claimed.** The unsound advisory that made G8 red is fixed by **A-035**, not by anything
here. One pass/fail behaviour **did** change, and it is recorded rather than glossed: a report
carrying a yanked warning was read as an unreadable report, so G11 **failed** on it; it is now
counted and reported, and G11 passes. No statement in this register about a gate *failing* on a
yanked finding is affected, because none was made before this correction was measured.

| | |
|---|---|
| **event** | any change to `deny.toml`'s `[advisories]` section, to the `cargo audit` invocation in G11, to the G11 success message, or to the shape the G11 report parser accepts |
| **date** | 2026-11-13; G11's failure path corrected 2026-11-14; the warning-shape rule corrected 2026-11-15 |
| **severity** | **Medium for behaviour, Medium for the record.** **Corrected 2026-11-14: the earlier severity was wrong, and so was the claim it rested on.** This row originally read "Low for behaviour, Medium for the record" on the grounds that "neither gate was wrong: G8 failed correctly and **G11 passed correctly**". G11 did NOT pass correctly. Its failure path reported an operation failure as "an advisory", discarded the diagnostic, and turned an unreadable or malformed report into a clean-audit **pass** -- and, separately, a report containing vulnerabilities could pass whenever the process exited 0. Those are false greens: a gate that reports success from a measurement it never made, or from a measurement that said the opposite. The severity is therefore **Medium for behaviour**, not Low. The record-keeping half stays Medium: what was wrong was both the gates' behaviour and the tree's own description of them, and a description that understates a gate is how a real failure gets carried as "known baseline debt" instead of being fixed. |

### A-037 — the yanked `async-executor 1.14.0` remediated: `1.14.0 -> 1.14.1`

**This closes the yanked `async-executor` finding and nothing else.** No manifest changed, no
advisory exception was added, no gate was weakened, and the `keyring`/`secret-service`/`zbus`
subtree was **not** migrated: **F-26c remains OPEN**, **F-26b/S-30 remain OPEN**, **S-11
remains OPEN**, **S-31 remains implemented but not complete**, and **F-26 remains OPEN**. The
three **unmaintained** zbus-family findings (`zbus_names` 4.3.4 / RUSTSEC-2026-0371,
`zvariant` 5.15.0 / -0370, `zvariant_derive` 5.15.0 / -0372) **remain open** and are not
closed by this work. Nothing here is a release-readiness claim.

**The finding, and why a yanked version is not a low-severity one.** `async-executor`
1.14.0 is yanked in the crates.io index, and the reason is recorded upstream: **smol-rs/async-executor
issue #163**, "Use-after-free when a Waker fires during Executor::drop (regression in
1.14.0)". The report carries a reproducer and ThreadSanitizer output. The `schedule` closure
holds the state by reference and its second statement touches the state *after* the runnable
has been published:

```text
move |runnable| {
    let result = state.queue.push(runnable);   // published -- another thread can take it now
    debug_assert!(result.is_ok());
    state.notify();                            // still touches `state`
}
```

`Executor::drop` reclaims the `Arc` and frees, so a waker firing between those two lines can
free the allocation underneath it; the reference remains reachable through `Waker` clones after
the executor is gone. This is undefined behaviour in safe Rust. The issue records that 1.14.0
reproduces and 1.13.3 does not, and that the difference traces to the change that replaced the
owned `Arc<State>` in the schedule closure with `Pin<&'a State>`.

**The fix, and why no manifest changed.** Upstream **PR #164** reverted the change
responsible, and the fix shipped as **v1.14.1** (published 2026-11-02), whose release note
reads "Fix use-after-free when a Waker fires during Executor::drop (regression in 1.14.0).
(#164)". The maintainer closed the issue stating that the fix has been released in 1.14.1 and
1.14.0 was yanked.

The resolution was a **lockfile-only** targeted update:

```
cargo update -p async-executor --precise 1.14.1
```

`zbus 5.19.0` declares `async-executor = { version = "^1.11.0", optional = true }`, and
1.14.1 is inside that range, so no manifest constraint had to change.

**Registry facts, read from the local index cache cargo resolves against** (not from a
summary):

| Version | Yanked | Checksum |
|---|---|---|
| `1.13.3` | no | `497c00e0fd83a72a79a39fcbd8e3e2f055d6f6c7e025f3b3d91f4f8e76527fb8` |
| `1.14.0` | **yes** | `c96bf972d85afc50bf5ab8fe2d54d1586b4e0b46c97c50a0c9e71e2f7bcd812a` |
| `1.14.1` | no | `f426a31126c735126297bc5ea7a521263c9faff4f63ca415267ee625651c4f37` |

The lockfile's new checksum is `f426a31126c735126297bc5ea7a521263c9faff4f63ca415267ee625651c4f37`,
which matches the index entry for 1.14.1.

**The exact lockfile delta — two changed lines, one package.** The whole diff is:

```
-name = "async-executor"
-version = "1.14.0"
+version = "1.14.1"
-checksum = "c96bf972d85afc50bf5ab8fe2d54d1586b4e0b46c97c50a0c9e71e2f7bcd812a"
+checksum = "f426a31126c735126297bc5ea7a521263c9faff4f63ca415267ee625651c4f37"
```

The package set is **unchanged at 276**: exactly one `(name, version)` pair changed
(`async-executor 1.14.0 -> 1.14.1`), **no** package was added or removed, **no** other
version moved, **no** other checksum changed, and **no** other package's dependency edge
changed. This was checked by comparing every package's full lockfile stanza before and
after, not by reading the diff hunks: **no unrelated package and no unrelated edge moved.**
That was the condition for accepting this change, and it held.

**The dependency path is unchanged.** `cargo tree -e features -i async-executor` reports the
same path as before, with the version updated:

```
async-executor v1.14.1
└── async-executor feature "default"
    └── zbus v5.19.0
        ├── zbus feature "async-executor"
        │   └── zbus feature "async-io"
        │       └── zbus feature "default"
        │           └── zbus-secret-service-keyring-store v1.0.1
        │               └── zbus-secret-service-keyring-store feature "crypto-rust"
        │                   └── keyring v4.2.0
        │                       └── keyring feature "v1"
        │                           └── orxnud-platform-secrets v0.1.0
```

**Reachability, assessed rather than assumed.** The advisory's precondition is a waker
firing from a thread that is not driving the executor, concurrently with the executor being
dropped. OpenRayNux does not construct an `async_executor::Executor` itself; the crate
arrives through `zbus`'s `async-io` feature, which is enabled by `zbus`'s default feature, via
the Secret Service keyring store. Whether a path in this repository's own code can produce
that schedule is **not established here**, and this work does not claim it. The version was
moved anyway, for the reason this register used for the four `rustls 0.23.45` advisories,
for **A-015** and for **A-035**: the fix is a patch release inside an already-permitted
range, it costs nothing, and "no advisory is currently reachable" would be a statement about
today's call graph rather than a property that survives someone changing a dependency. Here
the argument is stronger than for those, because the upstream issue carries a **reproducer**
rather than a description.

**Gate evidence, measured with the CI-pinned tools** (`cargo-deny 0.20.2`,
`cargo-audit 0.22.2`, `rustc 1.98.1`):

| Gate | Command | Before | After |
|---|---|---|---|
| G8 (licences) | `cargo deny check licenses` | exit 0 | exit 0 — `licenses ok` |
| G8 (supply chain) | `cargo deny check bans sources advisories` | exit 0 | exit 0 — `advisories ok, bans ok, sources ok` |
| G11 | `cargo audit` | exit 0 — **4** allowed warnings (3 unmaintained, 1 yanked) | exit 0 — **3** allowed warnings (3 unmaintained) |
| G9 | `cargo nextest run --workspace --all-targets` | 2040 passed, 6 skipped | **2040 passed, 6 skipped** |

`./scripts/ci-gates.sh` exits 0 with `all selected gates passed` (G12 skips with its loud
message, as it always does without a release tag). The **yanked** finding is now absent from
both scanners: `cargo deny check bans sources advisories` reports no `warning[yanked]`, and
`cargo audit --json` reports `vulnerabilities: 0` and `warnings: {unmaintained: 3}` — the
three unmaintained zbus-family crates and nothing else.

**A note on what the yanked finding was, and was not.** `deny.toml` classifies a yanked
version as a **warning**, and that policy is unchanged by this work. But the policy is not a
judgement that a yanked version is harmless: a yank is the publisher asking Cargo not to
select that version in **new** resolution — it deletes nothing, and an existing `Cargo.lock`
keeps resolving to it, so a yanked version can sit in a lockfile indefinitely. The yank here
came with a **use-after-free** and a yank of the offending version, which makes the
provisional "warning" classification here a description of the *policy*, not a statement
about the *risk*. That distinction is why this entry records the upstream issue and the
reproducer rather than treating the removal of a yanked version as routine housekeeping.

**What was deliberately not done.** No manifest was edited. No advisory id was added to
`deny.toml`'s `ignore = []`, which remains empty. No gate was weakened. The
`keyring`/`secret-service`/`zbus` subtree was **not** migrated, and the three unmaintained
zbus-family crates were **not** silenced: silencing them would need the compatibility and
credential-semantics assessment recorded as open work, not a lockfile edit.

**A correction to the sequencing assumption this work was planned under.** It was expected that
a zbus 5 -> 6 migration would **not** remove `async-executor` from the dependency graph,
because zbus 6.2.1's registry entry still lists `async-executor ^1.11.0` as a non-optional
dependency. **That expectation is wrong, and the difference is the dependency *kind*.** The
zbus 6.2.1 index entry lists `async-executor` with `kind = "dev"`, and a dev-dependency of
a crate is **not** part of that crate's **consumers'** dependency graph. Measured directly: a
scratch crate depending on `zbus = "=6.2.1"` resolves a graph with **zero**
`async-executor` nodes and no `async-executor` entry in its `Cargo.lock`; the same holds for
zbus 6.3.0. zbus 5.19.0, by contrast, lists it as `kind = "normal"`, which is why it is in
this repository's graph.

So the `async-executor` removal does **not** have to wait for Phase 3 — it is reachable by
this lockfile update alone, and Phase 3 is about the **three unmaintained** crates and about
credential-storage semantics, not about `async-executor`. This is recorded here because the
planning assumption was checked rather than inherited, and because the difference between
`kind = "normal"` and `kind = "dev"` decides whether a crate is in a consumer's build at
all.

**Not claimed.** No Windows validation was performed by this work. The upstream defect is a
concurrency defect, and this work does not claim the race is reachable from OpenRayNux's code
-- only that the affected version was in the Linux dependency graph and has been moved off it.
The three unmaintained zbus-family findings remain. The two "leaky" sandbox tests are
unrelated to this work and were not introduced by it. **No release-readiness is claimed.**

| | |
|---|---|
| **event** | any change to `async-executor` in any manifest or to `Cargo.lock`; and any change to `deny.toml`'s `[advisories]` policy |
| **date** | 2026-11-13 |
| **severity** | **High for the defect, Medium for the process.** The advisory is a use-after-free with a published reproducer, in a crate that was in the production dependency graph. The process point is that it was carried as a *warning* for a week, and a yanked version that upstream yanked **because of a use-after-free** is not a finding that should be filed under "policy says warnings are fine". |

### A-038 — Phase 3 investigated, not implemented: the upstream path exists but is not released

**This is an investigation record. It changes no dependency, no manifest, no gate and no
code.** The three **unmaintained** zbus-family findings (`zbus_names` 4.3.4 /
RUSTSEC-2026-0371, `zvariant` 5.15.0 / -0370, `zvariant_derive` 5.15.0 / -0372) **remain
open**, and nothing here closes them: **F-26c remains OPEN**, **F-26b/S-30 remain OPEN**,
**S-11 remains OPEN**, **S-31 remains implemented but not complete**, and **F-26 remains
OPEN**. No release-readiness is claimed.

**Objective 1 — upstream maintainer intent: there is none to establish.** The relevant
upstream work is **open-source-cooperative/zbus-secret-service-keyring-store PR #39**, "Move to
secret-service 6 and zbus 6 (waits on secret-service 6.0.0)". Measured state of that PR:
**OPEN and `isDraft: true`**, `mergeable: MERGEABLE`, created 2026-11-09 and **not updated
since creation**, with **0 review comments, 0 issue comments, 0 formal reviews and 0
check-runs** on the head SHA `23e8480`. The PR body states its own gating condition
explicitly: *"This waits on secret-service 6.0.0. It depends on `6.0.0-rc.1` because that is
the only zbus 6 release so far. I've opened it as a draft so you have it as rc feedback; once
6.0.0 is out, the requirement can become `"6"` and this can be marked ready."*

So the versioning decision the PR author left to the maintainers — *"Whether that makes this
a 1.x or a 2.0 release is your call"* — is **still open, and the PR is explicitly parked
waiting for a release that does not exist**. The adapter's release history has not moved
either: v1.0.1 (2026-08-15) is still the latest, and v1.0.0 was 2026-04-21. **There is no
upstream signal to plan against**, and the PR's own test results are contributor-reported
rather than upstream-CI-verified, because no check-runs are attached.

**Objective 2 — whether a stable Secret Service 6 preserves the blocking API and the existing
credential operations.** A stable **`secret-service 6.0.0` does not exist**: the registry lists
only `6.0.0-rc.1` as the 6.x line. The distinction is worth stating precisely, because it is
narrower than "6.0.0 does not exist": the release candidate **is** tagged and published
upstream — `secret-service-rs` carries the release `v6.0.0-rc.1`, published **2026-11-06**, and
crates.io carries `6.0.0-rc.1` with `max_stable: 5.2.0` and `max_version: 6.0.0-rc.1`. What
remains unpublished is the **stable** `6.0.0`, and that is the specific thing upstream PR #39
waits on. The question was therefore answered against the release
candidate, which is the only thing that could be answered, and it is answered
**affirmatively on the blocking API**:

* the `blocking` module exists in both 5.2.0 and 6.0.0-rc.1, and the public blocking
  surface is unchanged — `connect`, `connect_with_existing`, `get_all_collections`,
  `get_collection_by_alias`, `get_default_collection`, `get_any_collection`,
  `create_collection`, `search_items`, `unlock_all`, `get_item_by_path`,
  `get_collection_by_path`, `is_locked`, `ensure_unlocked`, `unlock`, `lock`,
  `get_attributes`, plus `create_item`, `get_secret`, `set_secret` and `delete` on items;
* the `Error` enum changes shape (`Zvariant(zvariant::Error)` is present in 5.2.0 and absent
  in 6.0.0-rc.1), which is the public-API change the PR flags;
* **the credential operations were exercised against a live Secret Service**, not inferred
  from a compiling API. A `gnome-keyring-daemon` and a session bus are present on this host
  (`org.freedesktop.secrets` answers `Peer.Ping` on
  `unix:path=/run/user/1000/bus`), so the same program was run against both stacks against
  the real `Login` collection:

  | Operation | secret-service 5.2.0 | secret-service 6.0.0-rc.1 |
  |---|---|---|
  | create | `orxnud-phase3-probe-339993` written | `orxnud-phase3-probe-340628` written |
  | retrieve | returned the written value | returned the written value |
  | update | returned the updated value | returned the updated value |
  | delete | done | done |

  **A credential written by the OLD stack was then read by the NEW stack**: an item created
  with `secret-service 5.2.0` carrying `written-by-secret-service-5` was read through
  `secret-service 6.0.0-rc.1` and returned that exact value. **Pre-existing credentials
  survive the migration**, on a live keyring.

  What was **not** exercised: a wrong-password/unlock failure path, and an
  `orxnud-platform-secrets` end-to-end run against the migrated stack.

**Objective 3 — the feature mapping in PR #39, assessed independently.** The diff is six
files and 14 changed lines. The substantive part is `Cargo.toml`: `secret-service` `"5"` ->
`"6.0.0-rc.1"`, `zbus` `"5"` -> `{ version = "6", default-features = false }`, MSRV
`1.88` -> `1.89`, and the four `rt-*` features remapped because **secret-service 6 has no
runtime-specific crypto features** — its feature set is now `crypto-openssl`, `crypto-rust`,
`default`, `rt-default`, `rt-tokio`. The compatibility aliases keep the old names building:
`rt-async-io-crypto-rust` -> `["crypto-rust"]` and `rt-tokio-crypto-rust` ->
`["crypto-rust", "secret-service/rt-tokio"]`.

The runtime consequence is the part worth stating plainly: **the old
`rt-async-io-crypto-*` features no longer select an async-io runtime**, because secret-service
6 brings its own runtime (zbus 6's `zruntime`). The name survives; the runtime does not.
That is a real behavioural change for any dependent that selected those features
explicitly.

**Which of those features this repository actually selects** was measured rather than
assumed. `keyring 4.2.0` requests the adapter with **`features = ["crypto-rust"]`** and
`default_features = true`; the adapter defines **no `default` feature** in either the
released 1.0.1 or the PR head, so `default_features = true` selects nothing. The `rt-*`
aliases are therefore **not selected on our path**. Our path is `crypto-rust` only, and
`crypto-rust` is unchanged by the PR.

**Objective 4 — whether the complete resolved graph removes the three unmaintained crates.**
Verified on the **full chain**, not on the direct zbus dependencies: `keyring 4.2.0` ->
adapter (PR head) -> `secret-service 6.0.0-rc.1` -> `zbus 6.3.0`, resolved with
`[patch.crates-io]` pointing the adapter at the PR head. In that resolved lockfile
(96 packages):

| Crate | Present? |
|---|---|
| `zbus_names` | **ABSENT** |
| `zvariant` | **ABSENT** |
| `zvariant_derive` | **ABSENT** |
| `async-executor` | **ABSENT** |

All four are gone, and the resolution is reproducible.

**Objective 5 — whether the adapter flows through the existing `keyring 4.2.0` constraint
without changing our credential behaviour.** Two parts, both measured.

*Constraint.* `keyring 4.2.0` requires the adapter at **`^1`**, and the PR head keeps
**`version = "1.0.1"`** with no version bump in the diff. So a 1.x release of the adapter
satisfies `keyring 4.2.0` as it stands and reaches `keyring` users through `cargo update`; a
2.0 release would need a `keyring` release too. **The MSRV is not a blocker here**: the PR
raises the adapter's MSRV to `1.89`, and this repository pins `rustc 1.98.1`.

*Behaviour.* The exact API surface `crates/orxnud-platform-secrets` uses —
`keyring::Entry::new`, `set_password`, `get_password`, `delete_credential`, and
`keyring::Error::NoEntry` — **compiles unchanged** against `keyring 4.2.0` with the adapter
PR patched in, `secret-service 6.0.0-rc.1` and `zbus 6.3.0`.

**Why this is an investigation and not an implementation.** The upstream route is real and
mechanically proven, but it depends on a release that does not exist. Adopting it now would
mean pinning a **release candidate** (`secret-service 6.0.0-rc.1`) in the credential path of
a credential store, on the strength of a **draft** PR with **no maintainer response**, and
against an upstream whose own compatibility alias (`rt-async-io-*`) silently changes which
runtime is used. The three findings are `unmaintained` warnings under
`unmaintained = "workspace"` — they do not fail the gate, and the crates are transitive.
That is the trade this row records, and the decision belongs to a separately authorised change
once upstream has published.

**Also recorded, because it changes the sequencing: Phase 3 is NOT a prerequisite for
removing `async-executor`.** The planning assumption was that zbus 6 still depends on
`async-executor`, so migrating would not remove it. **That is wrong, and the difference is
the dependency *kind*.** zbus 6.2.1 and 6.3.0 list `async-executor` with `kind = "dev"`,
and a dev-dependency is **not** part of a crate's **consumers'** dependency graph. Measured
directly: a scratch crate depending on `zbus = "=6.2.1"` resolves a graph with **zero**
`async-executor` nodes and no `async-executor` entry in its `Cargo.lock`; the same holds for
zbus 6.3.0. zbus 5.19.0 lists it as `kind = "normal"`, which is why it is in this
repository's graph at all. So the `async-executor` removal was reachable by the lockfile
update alone (**A-037**), and Phase 3 is about the **three unmaintained** crates and about
credential-storage semantics.

**A separate finding, not a Phase 3 item: `s30_restore_not_public` depends on live registry
access.** The DNS incident during A-037's verification exposed this. The test compiles a
probe crate with `cargo check`, which resolves `thiserror`, `serde` and `rusqlite` from the
registry, so a DNS failure fails it for an unrelated reason. Measured, and the options differ
materially:

| approach | with the registry index cache present | with the index cache absent |
|---|---|---|
| current (`cargo check`) | works | fails on DNS |
| `cargo check --offline` | **works, and produces the same E0603/E0624 stderr the assertion requires** | fails: "no matching package named `thiserror`" |
| `cargo check --offline` + `cargo vendor` | works | **works — the probe fails to compile for the right reason with the index hidden** |

So `--offline` alone removes the *network* dependency but still needs the local index cache;
`cargo vendor` makes the probe genuinely hermetic. Two cautions if this is taken up: the
vendored tree is ~64 MB and 35 crates, so it is a cache rather than a committed artefact; and
a **resolution** failure produces stderr that does **not** mention `RestoreGuard`, `restore`,
`E0624` or `E0603` (0 matching lines, measured), so the existing second assertion would
correctly fail rather than let a broken probe pass. The failure mode is loud, not silent —
which is the property that matters most here.

**Monitoring, and the baseline against which a re-check is measured.** There is **no recurring
automation** in this repository for this: a scheduled job that repeatedly checked unchanged
information would be infrastructure with no claim behind it. The arrangement is GitHub watch
plus an on-demand re-check, and the baseline is recorded here so that a later re-check can say
what changed rather than merely re-reporting a state.

**The Watch subscriptions are not yet in place.** The arrangement is agreed, but the
authenticated account was measured as **not subscribed** to either repository
(`user/repos/{owner}/{repo}/subscription` returns "not subscribed" for both). Until that is
changed, the "GitHub watch" half of the arrangement is **not operational**, and this row must
not be read as claiming that a notification will arrive. The on-demand re-check works today
and is the half in use; the watch is the half still outstanding.

| Watched | Baseline at 2026-11-14 |
|---|---|
| `open-source-cooperative/zbus-secret-service-keyring-store` — PR #39 | `state=OPEN draft=true head=23e8480 updated=2026-11-09 reviews=0 comments=0` |
| `open-source-cooperative/secret-service-rs` — releases | `v6.0.0-rc.1` (2026-11-06), `v5.2.0` (2026-08-29), `v5.1.0` (2025-09-03) |
| crates.io — `secret-service` | `max_stable: 5.2.0`, `max_version: 6.0.0-rc.1`; **no stable 6.x** |

A re-check verifies the crates.io release status, PR #39's state, maintainer reviews, the CI
results on the PR head, and the adapter's compatibility with the existing `keyring` dependency.
The change worth watching is the **stable** `secret-service 6.0.0` reaching crates.io: that is
the event this row's milestone names, and until it happens the three unmaintained findings stay
warnings under the current policy and the migration stays unimplemented.

**Not claimed.** No upstream release was merged, no profile was changed, no dependency was
updated for this row, and no credential-compatibility claim is made beyond what was exercised:
create, retrieve, update, delete and cross-version read, on one host, with the release
candidate rather than a stable release, and without the unlock-failure path or an
`orxnud-platform-secrets` end-to-end run. The PR's own reported test results are
contributor-reported, not upstream-CI-verified.

| | |
|---|---|
| **event** | a **stable** `secret-service` 6.x release (the release candidate is already published, so `6.0.0-rc.1` is not the event); any release of `zbus-secret-service-keyring-store` or `zbus` 6.x; any change to `crates/orxnud-platform-secrets`'s use of `keyring`; and any upstream decision on PR #39's versioning |
| **date** | 2026-11-13; monitoring baseline recorded 2026-11-14 |
| **severity** | **Not a defect.** This row records an investigation whose conclusion is that the three unmaintained findings are **not urgent**: they are transitive, they are warnings under the current policy, they do not fail the gate, and the upstream fix exists but is unreleased. It also records the one thing that **is** actionable independently: the `s30_restore_not_public` probe's registry dependence. |

### A-039 — the S-30 visibility probe no longer depends on the registry

**This closes a CI-reliability defect and nothing else.** It is a reproducibility defect
in the test harness, not a security vulnerability in the application, and it changes no
product behaviour. **F-26c remains OPEN**, **F-26b/S-30 remain OPEN**, **S-11 remains OPEN**,
**S-31 remains implemented but not complete**, and **F-26 remains OPEN**. The three
**unmaintained** zbus-family findings remain open, and the `async-executor` remediation is
recorded in **A-037** and the Phase 3 investigation in **A-038**. No release-readiness is
claimed.

**The defect.** `crates/orxnud-store/tests/s30_restore_not_public.rs` compiles a probe
crate against `orxnud-store` as an external consumer, to establish that `Backup::restore`
is unreachable from outside the crate. It did that with `cargo check` in a temporary
directory. The probe is a separate cargo project, so **resolving it needs the registry
index** — `orxnud-store` pulls `serde`, `serde_json`, `thiserror` and `rusqlite`, and
`libsqlite3-sys` pulls `cc`.

A DNS failure therefore failed the test for a reason that has nothing to do with
visibility. This was observed during **A-037**'s verification: the run failed with
`error: failed to get \`thiserror\` as a dependency` and `Could not resolve host:
index.crates.io`, on a tree whose dependency change could not have caused it. It was
confirmed environmental rather than a regression by running the same test in isolation
(passes) and on the base commit in a separate worktree (also passes); the full gate run
then passed cleanly on re-run.

**The fix.** The probe's dependency set is **vendored**, and the probe is compiled with
`--offline` against that vendored tree with the registry source replaced by it. The
sources are then in the vendor directory, so nothing has to be resolved or downloaded at
test time.

Vendoring itself needs the index — it resolves the graph before copying the sources — so
it happens **once**, into a cache under `target/`, and every later run reuses it.

The cache is keyed by a fingerprint of **everything that determines what the probe
resolves to**: the probe source, and the contents of the workspace lockfile, the root
manifest, and the manifests of the two path dependencies. A change to any of them produces
a different directory, because the cached vendor tree carries a **resolution** — a set of
pinned versions — and a stale one would be checked against a graph the workspace no
longer uses.

The probe's lockfile is **seeded from the workspace's** rather than generated fresh, so the
probe resolves to the versions this tree pins rather than to whatever the resolver would
pick. The probe is a different package from the workspace, so cargo adds it to the seeded
lockfile; that is a local addition and does not change the pinned version of anything else.
Without the seed, the vendored tree could carry versions the workspace does not use, and
the "same versions" claim below would be an accident of timing rather than a property.

**A gap this closed, found in review of its own first form.** The first version of this
change fingerprinted only the probe source and the crate path, and did not seed the probe's
lockfile. A dependency update could therefore change the workspace resolution without
changing the cache key, and the probe would reuse the older vendored graph. That was
reproduced: modifying the workspace `Cargo.lock` alone left the cache directory unchanged.
The checksum verification still protected the cached tree against *corruption*; what it
does not do is establish that the cached tree still matches the *current* workspace graph.
That distinction is why the fingerprint and the seed are separate fixes and both are needed.

**Nothing generated is committed.** `target/` is git-ignored; the vendor tree and the
prepared probe project are build artefacts and are never written to the source tree.
What IS committed is the change itself -- **one file**,
`crates/orxnud-store/tests/s30_restore_not_public.rs` -- plus this register entry.

**Measured, per acceptance criterion.**

| Criterion | Result |
|---|---|
| Probe passes with registry/network access unavailable | **PASS** — with the registry index, cache and source directories all hidden, the PROBE test passes, and so do the cache-key, wrong-reason and cache-validation tests. One test in the file does not: `preparation_refuses_when_vendoring_fails_even_with_a_populated_registry_cache` needs a POPULATED REGISTRY CACHE by construction, because that is the scenario it exists to cover, and it REFUSES when the registry is absent rather than passing for a weaker reason. The scope is stated in the file's own module documentation rather than left for a reader to discover |
| Probe passes with an empty Cargo index/cache | **PASS** — same run: index, cache and `registry/src` all moved aside |
| The probe run cannot fall back to ordinary registry sources | **PASS** — the probe test hides the vendor tree and asserts the build FAILS at the dependency source, naming the source it could not load. Source replacement is exclusive, so cargo cannot resolve through the registry when the vendored tree is gone; if the build had succeeded, the privacy error would have come from a build that never had the hermetic property. **Mutation-checked**: removing the source replacement from the generated configuration fails the test |
| The expected `E0603`/`E0624` failure is still detected | **PASS** — the probe still fails with `error[E0603]: struct \`RestoreGuard\` is private`, `error[E0624]: associated function \`acquire\` is private`, `error[E0624]: method \`restore\` is private`, and the assertion still requires stderr to name the mechanism |
| A deliberately broken probe fails the test | **PASS** — with the bypass lines removed from the probe, the test FAILS with "the probe must fail specifically because the restore path is unreachable from outside the crate" |
| A failed preparation cannot pass as a good one | **PASS** — `prepare_probe()` returns a reason instead of skipping, and two failure-injection tests assert the CAUSE, not merely that it failed: `preparation_refuses_when_the_workspace_lockfile_is_missing` and `preparation_refuses_when_vendoring_fails_even_with_a_populated_registry_cache`. Both were **mutation-checked**: making the lockfile copy optional, and separately making the vendoring failure non-fatal, each fails its test |
| The vendoring guard holds with a populated registry cache | **PASS** — the second test runs the REAL `cargo vendor`, which succeeds against the local registry cache, and then fails the way a broken vendoring step would. The test asserts that the real vendoring succeeded (so the populated-cache scenario was genuinely exercised), that the refusal names the wrapper's own failure rather than an unrelated one, and that **no probe was promoted** — a promoted probe could compile against Cargo's ordinary registry sources and report a visibility answer the hermetic property never earned |
| Vendored dependencies are pinned and checksum-verified | **PASS** — every vendored crate carries a `.cargo-checksum.json` (45 of 45 in the cache measured), and cargo **refuses** a vendored crate whose package checksum disagrees with the lockfile (`error: checksum for \`bitflags v2.13.2\` changed between lock files`), so the pin is enforced rather than assumed. **The limit of that enforcement is stated in the two further claims below: Cargo cannot recompute a crate's tarball checksum from a directory, so the pin is enforced against the tree's METADATA, not against a modified source whose listed checksum was updated with it** |
| A dependency update invalidates the cache | **PASS** — changing only the workspace `Cargo.lock` produces a different cache directory, so the old vendored graph cannot be reused; the probe's lockfile is seeded from the workspace's, so the vendored versions are the workspace's pins |
| A damaged cache is not silently trusted | **PASS** — a cache is reused only if its `Cargo.toml` and `.cargo/config.toml` equal the generated strings byte for byte and its vendor directory exists; otherwise it is REBUILT. This is not hypothetical: with the local registry cache populated and the configuration emptied, the probe still fails with the same E0603/E0624 privacy errors, so the old marker-file check would have reported the mechanism unreachable while the probe was in fact compiled through Cargo's ordinary registry sources. A regression test drives the real `prepare_probe()` and the real `cache_is_valid()` with a **fake** cargo whose `vendor` step creates a vendor directory -- it does **not** perform real vendoring, and the cache it prepares is a fixture rather than a real one. It empties the configuration while leaving the marker file present, retries, and asserts the cache was rebuilt; it then removes the lockfile, on its own, and asserts that too is rejected and rebuilt. The measurement with a populated registry quoted above is a **separate, manual experiment**, not something the test does. **Mutation-checked**: restoring the marker-file check fails the test, and removing the lockfile check fails it too |
| A probe that failed for another reason cannot satisfy the check | **PASS** — the matcher requires one of rustc's two privacy codes AND the item it names, **on the same diagnostic line**: E0603 with `RestoreGuard`, or E0624 with `acquire`/`restore`. The previous form accepted any mention of the word, which is what rustc reports for a type mismatch or a wrong argument count -- exactly what it would say if `restore` were made public with a changed signature. Searching the whole of stderr was still too loose: an unrelated E0603 about a DIFFERENT item could be paired with the name appearing in the source excerpt. A regression test compiles real E0308, E0061 and an unrelated-E0603 diagnostic against a throwaway crate, and asserts the matcher rejects all three while accepting the real privacy diagnostics. **Mutation-checked**: restoring the permissive matcher fails the test |
| The cached lockfile is validated, the vendored tree is an EXACT match for it, and the build is pinned to it | **PASS** — `cache_is_valid()` requires the prepared `Cargo.lock` to pin only packages the workspace pins -- the same name, the same version, and the same SOURCE, the probe's own package excepted -- and requires the vendored tree to correspond to the lockfile's **remote** dependency set **exactly, in both directions**: every remote pin -- a registry or git package -- must have its own directory in the tree, and every directory in the tree must be a real directory corresponding to a remote pin. A path dependency is NOT vendored -- cargo leaves it where it is -- so it takes no part in either direction, and a directory named after one is not something cargo put there. The probe is compiled with `--locked`, so cargo may not regenerate the resolution from the vendored tree. Without the pin check, a cache whose lockfile was removed or altered would be accepted and cargo would resolve from whatever the tree happened to contain. Without the completeness check **in both directions**, a lockfile that was truncated but still PARSED would be accepted, an EMPTY tree would be accepted, and a tree that had been partly deleted would be accepted -- a one-way check sees an empty tree and passes it. Without the **entry-type** check, a plain FILE or a SYMLINK with the right name would pass a name-based check while the source cargo would load is not there. Without the **source** comparison, a package of the same name and version from a different registry would pass. The regression test, over a scratch workspace whose lockfile has two remote pins and one local one: removes the lockfile **on its own**; TRUNCATES it so it still parses and still carries pins; bumps the version of the crate that is **not** vendored; empties the vendor tree; deletes one crate from it while the rest survive; adds a directory no pin accounts for; replaces a package directory with a regular FILE; adds a directory matching the LOCAL path dependency; and swaps a package's source for a different registry. Each is rejected. The probe test additionally removes the lockfile from the prepared project and asserts the build then fails on the LOCKFILE rather than on the privacy diagnostic. **Mutation-checked**: removing the lockfile check, removing either direction of the completeness check, removing the entry-type check, removing the source comparison, removing the subset check, and removing `--locked`, each fail a test. **Scope:** this validator is a PIN-TO-DIRECTORY MAPPING check, not a content-integrity check. It establishes which packages the tree must contain and that each entry is a real directory; it does not inspect what is inside one, so an empty or corrupt package directory passes it. Content integrity is enforced independently, by Cargo's own directory-source checksum verification at build time: a vendored crate carries `.cargo-checksum.json`, and tampering with one produces `error: the listed checksum of ... has changed` and the build fails (measured, exit 101) |
| The key describes the GENERATED project, not only the files around it | **PASS** — the generated manifest, the generated cargo configuration, and a cache-format constant are fingerprinted alongside the probe source and the four workspace files, and are written to disk **verbatim** from the same strings the key was computed over. A regression test asserts that changing the manifest, changing the cargo configuration, and changing the format version each change the key, and that the cache directory is named by the key the test exercises. All three were **mutation-checked**: removing any one of the three from the fingerprint fails the test |
| No unrelated CI or application behaviour changes | **PASS** — one file changed; the full gate script exits 0 |
| The ordinary full CI gates pass afterwards | **PASS** — `./scripts/ci-gates.sh` exit 0, `all selected gates passed`; G9 `2045 run, 2045 passed, 6 skipped` locally (the five extra tests are the failure-injection pair, the cache-key regression test, the cache-validation test and the wrong-reason test added by the fail-closed, invalidation and test-integrity changes), with the same pre-existing sandbox "leaky" tests noted elsewhere in this register and unrelated to this work; G2d `2 passed, 311 skipped`; on the hosted runner, **measured** `1889 run, 1889 passed, 116 skipped` — 1884 before this branch plus the five tests it adds, all five inside the hosted scope. The projection was exact, and it is now a measurement: the hosted run that includes these five tests is [run 43872806884](https://github.com/Ratherrayees/OpenRayNux/actions/runs/43872806884), and the figure is quoted as a result rather than as a projection |

**The versions the probe uses are the ones this workspace already pins.** Every one of the
47 packages in the probe's own resolution appears in the workspace's `Cargo.lock` at the
**same version** — verified by comparing the two lockfiles, not assumed.

**The failure mode remains loud.** A probe that cannot be resolved reports "no matching
package", which mentions none of `RestoreGuard`, `restore`, `E0624` or `E0603` — measured,
0 matching lines. The existing second assertion therefore **rejects** it rather than
letting it pass. This was verified in both directions: a genuinely broken probe fails the
test, and a resolution failure produces no matching lines. The test can fail; it must
never pass for the wrong reason.

**A note on what was found while verifying this, because it is a fact about the
pre-existing test rather than about this change.** The first attempt to verify "a
deliberately broken probe fails the test" corrupted only `main` in the probe, leaving the
bypass lines intact. The compile error for the corrupted `main` was reported **alongside**
the genuine `E0603`/`E0624` errors for the surviving bypass lines, so the mechanism was
still named and the test still passed — correctly, because the bypass really was still
being rejected. Only a probe with the bypass lines **removed** exercises the criterion,
and that is the form that was verified. The distinction matters: "the probe fails to
compile" and "the probe fails to compile *because the restore path is private*" are
different claims, and only the second is what this test asserts.

**A fail-closed gap this also closes, found in review of its own second form.** The first
form of this change skipped the work on failure: a manifest read that failed silently became
an empty fingerprint input, an unreadable workspace lockfile silently skipped the seed, and a
vendoring failure left the probe to run against Cargo ordinary registry sources -- where, with
a populated local cache, it could still compile and report the visibility answer WITHOUT the
hermetic property having been established. Every step is now REQUIRED: the reads, the
lockfile copy, the vendoring, and the existence of the vendor directory. Each failure returns
a reason rather than being ignored.

Two failure-injection tests pin that in both directions, and both were mutation-checked: making
the lockfile copy optional fails `preparation_refuses_when_the_workspace_lockfile_is_missing`,
and making the vendoring failure non-fatal fails
`preparation_refuses_when_vendoring_fails_even_with_a_populated_registry_cache`.
An earlier form of the first test asserted only `is_err()` and **passed with the guard
removed**, because the fixture was missing something else that also made preparation fail -- a
vacuous test reporting success. It now asserts the cause. The tests are the regression guard
for the exact defect this branch exists to remove.

The second test exercises the regression scenario rather than a synthetic stand-in for it. It
uses the REAL workspace and the REAL cargo, so the local registry cache is genuinely in play:
the wrapper runs the real `cargo vendor`, which SUCCEEDS against that cache, and then fails
the way a broken vendoring step would. The test asserts that premise explicitly, because a
wrapper that short-circuited `vendor` without running it would prove less than it claims --
and on a host with an empty cache it would have proved nothing at all. It also asserts that
no probe was promoted into place, because a promoted probe is exactly what would go on to
compile against Cargo's ordinary registry sources.

**A second gap in the invalidation contract, found in review, and closed.** The first form
of the cache keyed on the files around the probe: the probe source, the workspace lockfile,
and three manifests. The probe project's OWN manifest and cargo configuration are
GENERATED, and were not inputs to the key -- so a change to the generator, or to the
prepared-project format, could reuse a stale prepared tree, whose vendored tree carries a
RESOLUTION. This is not evidence that any particular run was wrong; it is an incomplete
invalidation contract.

Both generated files are now produced once, before the key is computed, fingerprinted, and
then written to disk **verbatim** from those same strings -- so a different byte in the
file is a different byte in the key. A cache-format constant covers the part of the
preparation that no file reveals: the LAYOUT of the prepared project, as opposed to its
contents. Fingerprinting the generated manifest also covers the crate PATHS, because the
manifest carries the two crates' absolute paths; that makes true a claim the earlier
comment already made and the earlier code did not deliver.

**Two further test-integrity gaps, found in review of the branch, and closed.** The
branch was reviewed at the PR-diff level and two problems were found in the test's own
integrity -- not in the property it measures.

**The cache-hit path trusted the marker file.** The cache was reused whenever
`.cargo/config.toml` existed, which proves only that a file exists. A damaged cache
keeping an EMPTY configuration would let cargo resolve the probe's dependencies through
Cargo's ordinary registry sources, and the probe would STILL fail with the privacy error
-- so the visibility test would pass having established nothing about hermeticity. This
was MEASURED, not hypothesised: emptying the configuration of a prepared cache, with the
local registry cache populated, reproduces exactly the same E0603/E0624 output. The
contents are now compared with the generated strings byte for byte and the vendor tree
is required; an invalid cache is rebuilt rather than accepted, and the rebuilt project
is bound to the vendored tree, which a regression test demonstrates by hiding the vendor
tree and watching the build fail at the dependency source.

**The compile-failure matcher was too permissive.** It accepted any stderr containing
`restore`, `RestoreGuard`, `E0624` or `E0603`. A type mismatch or a wrong argument count
mentions those names in the source excerpt and the note -- and those are exactly what
rustc reports if `restore` were made PUBLIC with a changed signature, which is the
regression the test exists to catch. The matcher now requires a privacy code AND the
item it names, and a regression test compiles real E0308 and E0061 diagnostics (against
a throwaway crate whose `restore` is public, so the product crate is not modified) and
asserts they are rejected.

**Two further gaps, found in the same review and closed.** The cached `Cargo.lock` was not
validated at all, and the probe was compiled without `--locked`: a cache whose lockfile had
been removed or altered would have been accepted, and cargo would have resolved from
whatever the vendored tree happened to contain rather than from the workspace's pins. Both
are now in place, and both are mutation-checked.

The lockfile check was then tightened twice more. Checking that every pin the cache carries
is a workspace pin is a SUBSET test, so a lockfile that had been truncated but still parsed
would satisfy it and the cache would be accepted; the build would fail later, when cargo
found the resolution incomplete, rather than the cache being rebuilt.

And the completeness check was then made BIDIRECTIONAL. Comparing the vendor tree with the
lockfile only in the direction "every directory has a pin" leaves three gaps: an EMPTY tree
passes it, a tree that has been partly deleted passes it if the survivors all match, and an
unreadable directory entry was silently dropped by `flatten()`. The tree must now also
correspond to the lockfile's **remote** dependency set -- every registry or git pin must
have its directory -- and a path dependency takes no part, because cargo does not vendor
one. This was a cache-validation and recovery gap, not a false green: the privacy result
was never at risk, because the probe's build would fail rather than silently succeed.

The validator was then tightened once more, on three points a name-based check cannot see.
A vendored crate is a DIRECTORY, and the check now requires `file_type().is_dir()`: a plain
FILE or a SYMLINK with the right name would otherwise satisfy a name-based check while the
source cargo would load from it is not there. The reverse direction now matches only REMOTE
pins, because `cargo vendor` copies registry and git sources and leaves a path dependency
where it is -- so a directory named after a local package is not something cargo put there,
and it must not be able to stand in for a missing remote package. And the package's SOURCE is
preserved and compared, not summarised as a boolean "remote": two packages of the same name
and version from different registries are different packages, and a lockfile that swapped
the source would otherwise pass. The measured cache is consistent with all three: 45 remote
pins, 45 vendor entries, every entry a real directory, and every remote pin from the
crates.io registry.

**What this validator is not.** It is a mapping check, not a content-integrity check: it
establishes WHICH packages the vendored tree must contain and that each entry is a real
directory, and it does not inspect the contents of one. An empty package directory, or a
crate whose sources were altered, would pass it. That is a cache-recovery limitation and
not a false-green privacy result -- Cargo would fail to load the package, and the build
would fail loudly rather than silently compiling from unverified source.

**What Cargo's checksums do and do not establish.** Three claims stay distinct, and the
second and third were measured rather than assumed.

* **The vendored tree matches the lockfile.** That is this validator's claim: the remote
  pins and the vendor entries correspond, exactly.
* **The vendored tree's contents are intact against ACCIDENTAL damage.** Cargo compares
  each vendored source file against the digest listed in its `.cargo-checksum.json`.
  Appending a line to a vendored crate's source produced `error: the listed checksum of
  .../bitflags-2.13.2/src/lib.rs has changed`, with the expected and actual digests, and
  the build exited 101. Cargo also anchors the tree's package checksum against the
  lockfile's: corrupting that metadata produced "error: checksum for `bitflags v2.13.2`
  changed between lock files", and the build exited 101.
* **The vendored tree's contents are AUTHENTIC.** That is NOT established by either
  mechanism. Cargo cannot recompute a crate's tarball checksum from a directory, so an
  actor able to modify a vendored source file AND its listed checksum is not detected:
  with both changed, the build proceeded to the probe's own expected privacy error with
  no checksum complaint at all (measured). Cargo's directory-source checksums are not a
  security mechanism, they do not protect against malicious changes, and they do not
  independently establish source authenticity.

So the corruption-detection mechanism is worth having, and it must not be described as an
adversarial integrity guarantee.

Two limits are stated rather than implied. The fixture the regression test uses is a scratch
workspace, because the real workspace's lockfile carries hundreds of remote pins and no
fixture tree can hold them all; and the fixture's vendored crates are real registry packages
at real versions, vendored under the names `cargo vendor --versioned-dirs` gives them,
because `cargo vendor` copies registry and git sources and leaves path dependencies where
they are. The unreadable-directory-entry path fails validation by construction, but it has
no regression test of its own: this suite runs as root, which bypasses the permission
checks that would produce one.

The matcher was also still too loose after the first correction: it searched the whole of
stderr for a code and a name, so an unrelated `E0603` about a DIFFERENT item could be paired
with the name appearing in the source excerpt. The code and the item must now be on the
SAME diagnostic line, and a regression test compiles a real unrelated-`E0603` diagnostic to
represent that failure mode.

**The hosted runner found a third defect in that matcher, and this is the record of it.** The
CI workflow sets `CARGO_TERM_COLOR: always` (`.github/workflows/ci.yml`), so rustc's
diagnostics arrive with colour escapes in them and the header is split across them:
`ESC[1mESC[91merror[E0603]ESC[0mESC[1m: struct `RestoreGuard` is privateESC[0m`. The
matcher compared the raw line against the prefix `error[E0603]:`, so on a host that
colourises its output it found **no** privacy diagnostic at all -- and the probe test
failed, having proved nothing about the mechanism it exists to check.

It is recorded here because **the test had never run on a hosted runner before this**:
every earlier run of it was local, where the colour setting is unset, and the gate suite
passed in both places for the whole of the S-30 work. The first hosted run of this change
failed on exactly this test, with the three expected privacy diagnostics plainly present in
the log and the matcher still declining to see them. Reproduced locally by setting
`CARGO_TERM_COLOR=always`: the test passes without it and fails with it.

The matcher now strips the ANSI escape sequences before it looks for the code and the item.
The escapes are **presentation, not content**: the code and the item are still on the same
diagnostic line, which is the property the matcher is about, and stripping them preserves it
exactly. The discipline is unchanged and is pinned in both directions: a colourised `E0603`
about a DIFFERENT item still does **not** satisfy the check, and a colourised diagnostic
about the restore path does. Four cases were added to the matcher's own regression test.

**What was deliberately not done.** No advisory exception, no gate change, no application
code change, and no general-purpose vendoring mechanism across the workspace. The vendor
tree is specific to this one probe's dependency set.

**Not claimed.** The probe's own resolution is still performed once, and that step needs
the index: a **first** run on a machine with no local cache at all still needs the
registry. What this change removes is the dependency on the registry from the **test
run**, which is where the DNS failure bit. A CI machine that has built this workspace
has the sources locally, so the vendoring step succeeds offline.

| | |
|---|---|
| **event** | any change to `crates/orxnud-store/tests/s30_restore_not_public.rs`, to the probe it compiles, to `Backup::restore`'s visibility, or to `CARGO_TERM_COLOR` in CI |
| **date** | 2026-11-13; the colour sensitivity corrected 2026-11-16 after the first hosted run |
| **severity** | **Low for behaviour, Medium for the record.** The test's verdict was never wrong — it was correct about the mechanism every time — but it could report a false failure for a reason unrelated to what it checks, and a test that fails for the wrong reason trains people to ignore it. The colour defect was the same kind of failure: a false failure for a reason unrelated to the mechanism, found only because the change was finally run on the hosted runner it is meant to run on. |

### A-040 — V-68's cause: the fixture claimed more tasks than the engine's concurrency budget, and the budget check is not atomic

**This closes the test-reliability half of V-68 and records a separate, still-open engine
defect.** The V-68 row said "the cause is still undiagnosed" and speculated that "it is a
concurrency test over a shared file, so the likely cause is timing under CPU contention rather
than a logic error". The fixture's own comment blamed `SQLITE_BUSY` under six writers. **Both
were wrong**, and this entry corrects them. The twelve occurrence records are kept exactly as
they were written; the diagnosis is new evidence about them, not a replacement for them.

**What was measured.** The failure was reproduced under controlled parallel load and instrumented
from inside the workers, so each claim attempt's outcome and the database's final state were
recorded rather than inferred:

| Condition | Runs | Failed | Claimed |
|---|---|---|---|
| in isolation, unmodified | 6 | **0** | 12/12 |
| under load (48 busy loops on 16 cores), unmodified | 14 | **7** | 8, 9, 11 — never 12 |
| under load, **fixture budget raised to 12** | 8 | **0** | 12/12 |

The third row is the control: the same fixture under the same load, with one variable changed.
It is what turns a correlation into a cause.

**The tasks were never lost.** The instrumented summary in a failing run:

```
TRACE SUMMARY claims=9  pending=3 running=9  leased=9
TRACE SUMMARY claims=8  pending=4 running=8  leased=8
TRACE SUMMARY claims=12 pending=0 running=12 leased=12
```

The "missing" tasks are **still `pending`**. Nothing was scheduled twice, nothing was reclaimed,
no cleanup ran, no lease expired: the workers simply ran out of attempts, each attempt being
refused with `concurrency limit reached: 8 live leases of 8`. Because
`EngineErrorKind::is_retryable` classifies `ConcurrencyConflict` as retryable, the fixture's
retry slept 20 ms and **spent another iteration on the same refusal**, and nothing in the
fixture ever completes a task to free a slot. So the classification is a **test-observation
error**, and the earlier "timing under CPU contention" reading was right about the *trigger*
(load) and wrong about the *mechanism* (the shared-file implementation was never at fault).

**The mechanism.** `EngineLimits::documented()` sets `max_concurrent_leases: 8`, while the
fixture enqueued and asserted **12**. The engine's budget check is `live_leases()` -- a `SELECT`
on the shared connection (`task_repo.rs`) -- performed in `claim_task_at` **before** the claim's
`BEGIN IMMEDIATE` transaction (`task_repo.rs`'s `tx()`). The read and the write are therefore
not atomic, and the passing run's own trace shows the consequence: `live_before=9`, `10`, `11`,
`12` against a budget of `8`, with the refusals reporting "9 live leases of 8" and "12 live
leases of 8". The fixture's assertion was only ever satisfiable because enough claims slipped
through that window; under load the windows widen and fewer slip.

**The fix, and what it does not weaken.** The fixture now uses `claim_limits()` --
`max_concurrent_leases: CLAIM_TASKS` with every other limit the documented one -- so the
assertion "every task is claimed exactly once" is about **claiming** rather than about winning a
race with the budget. The assertion itself is unchanged, as are the worker count, the attempt
count and the database check; no parallelism was reduced and no error was swallowed. A new case,
`the_concurrent_claim_fixture_budget_covers_its_tasks`, claims the tasks **one at a time on one
connection** -- where nothing can slip -- so it pins the relationship the concurrency test relies
on without relying on the race. **Mutation-checked**: with `claim_limits()` reverted to the
documented limits, that case fails (exit 1) while the concurrency test still passes load-free,
which is exactly the gap it exists to close.

**The separate defect, recorded here and now fixed in A-041.** `max_concurrent_leases` is
documented as a ceiling, and it was not enforced atomically: the budget check was a read outside
the claim's write transaction, so concurrent callers could each observe a count below the ceiling
and all proceed. That was a real engine defect, independent of the test, and it was deliberately
**not** fixed here: it touches the claim path, which is authority-adjacent and therefore carries
the weight ADR-0006 and the G2d gate give it. A-041 closes it with its own failing test and its
own reviewed change. Until that landed, `max_concurrent_leases` had to be read as a *target* the
engine usually kept, not as an invariant it guaranteed.

**What was deliberately not done.** No limit in `EngineLimits::documented()` was changed; the
documented 8 is untouched, and the fixture opts into a larger budget for itself. No gate was
weakened, no test was skipped or made conditional, and no parallelism was reduced. The occurrence
records were not rewritten.

**Not claimed.** The engine-side atomicity defect was open when A-040 was written and is closed
in A-041; the two outcomes are deliberately kept distinct. The three unmaintained zbus-family
crates, F-26c, F-26b/S-30, S-11 and S-31 are unaffected and remain as recorded elsewhere.

| | |
|---|---|
| **event** | any change to `EngineLimits::documented`, to `claim_task_at`'s budget check, to `TaskRepo::claim`'s transaction, or to the concurrent-claim fixture |
| **date** | 2026-11-16 |
| **severity** | **Low for behaviour, Medium for the record, and Medium for the engine defect it exposes.** The test was wrong about its own subject: it asserted a property it could only reach through a race, and the register said the cause was unknown when it was a documented budget. A suite that fails for a reason unrelated to what it checks trains people to discount it, and this one had already been discounted as "a flake" in twelve records. The engine defect is Medium on its own terms: a documented ceiling that is not enforced atomically is a ceiling that holds only while callers do not overlap. |

### A-041 — `max_concurrent_leases` is now enforced inside the claim transaction

**This closes the engine defect that A-040 recorded as separate and open.** The two outcomes are
kept distinct: A-040 closed the fixture-observation failure of V-68, this entry closes the
production ceiling's non-atomic enforcement. Neither is silently folded into the other.

**The invariant, stated explicitly.** At every instant, the number of live leases created by
this engine is **at most `max_concurrent_leases`**, regardless of how many callers are claiming
concurrently. A "live" lease is one whose `lease_expires_at_ms` is in the future at the instant
of the check -- the same predicate [`TaskRepository::live_leases`] has always used, so a crashed
worker's task still does not consume a slot forever. The ceiling is a ceiling, not a target.

**The defect.** `claim_task_at` and `claim_task_id` each read `live_leases()` on the shared
connection, compared it with the limit, and only then called a store method that opened its own
`BEGIN IMMEDIATE`. The check and the lease creation were therefore in different critical
sections. Two callers could observe the same count and both create a lease; with N+1 callers and
a budget of N, N+1 leases were created. A-040 found it because the V-68 fixture accidentally
depended on it; the engine's own regrowth was measured in this entry without that fixture.

**The failing test, written first.** `concurrent_claims_never_exceed_the_configured_lease_capacity`
and `targeted_claims_never_exceed_the_configured_lease_capacity` force the interleaving without
adding hooks to production code: the test holds an external `BEGIN IMMEDIATE` while N+1 callers
read the count and queue at their own `BEGIN`, so none can see another's lease before all have
passed the check. The callers signal once their engines are built; the brief wait after the last
signal only lets them reach their own BEGIN, which is a local operation. Against the unmodified
engine the generic case failed **6/6** runs with `left: 4, right: 3` (three callers allowed, four
leases created); the targeted case failed identically. That is the exact TOCTOU, not a
probabilistic scheduling artefact.

**The change.** The store gained `claim_with_budget` and `claim_specific_with_budget`, which run
the ceiling read on the transaction's own connection **immediately after `BEGIN IMMEDIATE`** and
before `take_lease`. Both the read and the lease creation are in one serialized critical section,
so a caller that observes a free slot holds the write lock until its own lease exists. The check
uses one shared `LIVE_LEASES_SQL` constant with `live_leases()`, so the two cannot disagree about
expiry. When full, the store returns a new `TaskRepoError::ConcurrencyLimitReached { live, max }`,
which the engine maps to `ConcurrencyConflict` with the **same message** its old pre-check
produced -- callers see an unchanged retryable reason for the same condition. The engine's
pre-transaction reads and `can_claim` calls are gone from both paths. The unbounded store methods
remain for callers that own the policy themselves (the store's own tests and fault injection);
the engine always supplies a ceiling.

**Verification.** Both tests passed 8/8 after the change (against 6/6 failures before), and each
is **mutation-checked**: reverting the generic path to the pre-transaction check makes the generic
test fail with `left: 4, right: 3`; doing the same to the targeted path fails the targeted test
with the same count. Full gate suite: `CI=true ./scripts/ci-gates.sh` exit 0, `all selected gates
passed`, **2048 run / 2048 passed / 6 skipped** (up two from the new tests), 181 boundary-gate
self-tests. `cargo fmt --all -- --check` and `cargo clippy --workspace --all-targets -- -D warnings`
are clean.

**What was deliberately not done.** No value in `EngineLimits::documented()` changed; the
documented budget remains 8. The unbounded store methods were not removed or made to enforce a
policy they do not own. No gate was weakened, no test was skipped or lowered, and V-68's own
fixture and occurrence records are untouched. The ceiling is enforced only for claims made
through `DurableEngine`; a direct caller of the store's unbounded methods is responsible for its
own policy, and that boundary is stated rather than implied.

**Not claimed.** That leases created outside this engine's claim paths are counted: the query
counts every durable row with a live lease, whatever wrote it, which is conservative in the right
direction. That the ceiling is checked again at commit or on heartbeat: it is checked at claim
time only. That the two new tests prove the *timing* of the external lock is exact -- it is not;
what makes them decisive is that they fail 6/6 against the unmodified engine and pass 8/8 after
it, and that both mutations restore the failure. The three unmaintained zbus-family crates,
F-26c, F-26b/S-30, S-11 and S-31 are unaffected.

| | |
|---|---|
| **event** | any change to `claim_task_at`, `claim_task_id`, `TaskRepository::claim*`, `enforce_lease_ceiling`, `LIVE_LEASES_SQL`, or the meaning of a live lease |
| **date** | 2026-11-17 |
| **severity** | **Medium.** A documented concurrency ceiling that is not enforced atomically is a limit that holds only while callers do not overlap -- which is precisely when it matters. The failure is silent in the direction that matters: every caller sees a successful claim, and nothing records that the ceiling was exceeded. |

### A-042 — F-26b: the recovery invariant, re-established against the current source

**This is an investigation, not a fix.** F-26b stays **OPEN**; nothing in this entry changes the
restore path, the tests, or the status of S-11, F-26c or S-31. The F-26b row's table is explicitly
a *pre-roll-forward* record — its line numbers no longer name the current source — so this entry
re-establishes the sequence from the code as it stands at `c21e28c`, states the invariant, and
designs the remaining tests.

**The sequence, as it actually runs now.** The public entry `restore_coordinated` (`backup.rs`)
acquires a `RestoreGuard`, then calls the crate-private `restore`. The guard takes exclusive
cross-process ownership **before** any checkpoint, verifies both sidecars against aliasing, then
runs `PRAGMA wal_checkpoint(TRUNCATE)` and refuses with `BackupError::Busy` if any reader is
present. The checkpoint is **state-preserving**: it folds committed frames into the main file but
does not change the database's logical content, and no sidecar is deleted. The `restore` then:

| # | Operation | Why it is here |
|---|---|---|
| 1 | `Durability::require()` | refuse on a platform that cannot make an intent durable, before staging or install |
| 2 | stage a full copy beside the database | nothing live is touched |
| 3 | `0600` the staged image, then verify its logical digest | an unverified or readable image is never named by an intent |
| 4 | `fsync_file(staging)` → `fsync_dir(parent)` → `publish_intent` | contents, then the *name*, then the durable commitment |
| 5 | `install_staged(db_path, staging, digest)` | the one implementation shared by rollback and crash roll-forward |
| 6 | `clear_intent`, discard prepared debris | idempotent: a crash before this simply repeats the install |

The F-26b concern — post-snapshot data entering the live database before the copy — is therefore
**narrower than the old table suggests, but not imaginary**. The checkpoint at guard acquisition
still precedes the intent; if a later step fails, the live database holds its *pre-restore logical
state* with the WAL absorbed, not the snapshot. The protocol never reports that as a successful
restore: the logical digest is the gate. What remains unestablished is whether the **intent
survives a crash** on every platform, because that is what makes step 5 replayable.

**The recovery invariant, stated explicitly.** For a restore of snapshot `S` to live database `D`:

1. **No false success.** `restore` reports `Ok` only when a logical digest read from `D` after
   install equals the digest of `S`. `integrity_check`, `schema_meta` and a byte-comparison were
   each measured to pass while the database was logically wrong; none of them can close this.
2. **The intent is the commit point.** An intent naming a staged image is published only after the
   image's contents **and its parent directory entry** are durable. From publication until the
   intent is cleared, any interruption is completed by `complete_outstanding_restore` on the next
   open, and every install is idempotent. No observer may read `D` as restored before publication.
3. **Pre-commit failures are logically state-preserving.** A failure before publication leaves
   `D` logically equivalent to its pre-restore state. The guard's checkpoint changes bytes, not
   logical content — "state-preserving" is about logical content, not byte identity.
4. **Platform precondition.** If the durability of the intent's directory entry cannot be
   established, the restore refuses. On Windows `std::fs::File::open` rejects a directory, so
   `Durability::report().directory_flushed` is false and `Durability::require()` refuses. The
   refusal occurs after the state-preserving checkpoint but **before staging, intent publication
   or install**, so it cannot destroy a recovery point.

**What is already proven (do not recreate it).** Nine deterministic failure/restart scenarios are
implemented in `recovery.rs` (A-012), with one-shot, per-thread `#[cfg(test)]` fault seams at
`BeforeIntentPublish`, `AfterIntentPublish`, `DuringCopy`, `BeforeFinalize`,
`DuringVerification`, `BeforeClearIntent` and `DirectoryFlush`, and every test asserts its fault
actually fired. Two tests pin the directory-durability discipline on Linux:
`the_staged_images_parent_directory_is_flushed_before_the_intent_is_published` asserts the
**order** in the operation log (file flush, then directory flush, then publish), and
`a_failed_directory_flush_prevents_progression_to_destructive_work` asserts that a `DirectoryFlush`
fault leaves the live database's logical state unchanged, publishes no intent, and leaves only
abandoned staging debris (`RestoreState::Prepared`). Those are the Linux evidence; they are not
the gap.

**The remaining evidence gaps and their test design.**

1. **Windows refusal, not Windows recovery.** Today there is no `cfg(windows)` test anywhere in
   `recovery.rs` or `backup.rs`. The missing deterministic test calls `restore_coordinated` on a
   Windows runner against a fresh database with a known logical digest and a valid snapshot, and
   asserts **all four** of: (a) the error is `DurabilityUnavailable` and names directory entries;
   (b) `intent_path_for` does not exist; (c) no staging file was published; (d) re-reading `D`
   yields the same logical digest as before the call. That last assertion is what distinguishes
   "refused before anything destructive" from a refusal that already corrupted the state — and
   it matters precisely because the guard's checkpoint runs before the refusal. The existing
   Windows CI job can run it unchanged.
2. **Windows crash recovery is not a test to write yet — it is a primitive to supply.** With
   native directory durability absent, there is no Windows restore to interrupt, so a
   "Windows crash mid-restore" test would be vacuous. The required primitive is
   `FlushFileBuffers` on a directory handle opened with `FILE_FLAG_BACKUP_SEMANTICS`; until that
   exists, `fsync_dir` must remain a documented no-op behind `Durability::require()`'s refusal.
   When it lands, the seven fault seams and the nine scenarios are already cross-platform
   (`#[cfg(test)]`, no environment variables, no public entry point), so the design is to run the
   **same** scenario suite on Windows and assert the same four invariant clauses — not to invent
   a Windows-specific recovery protocol.
3. **Directory durability on Linux needs no new test** for this entry: the ordering and fault
   tests above are the deterministic evidence, and the fault test asserts its firing.

**What was deliberately not done.** No code, test or platform primitive was changed; F-26b stays
OPEN for the same reason as before — the platform requirement is unmet. No failure injection was
added to production code (the seams are `#[cfg(test)]` only, one-shot and per-thread, and each
test asserts it fired). No status was altered for S-11, F-26c or S-31; each keeps its own record.
The F-26b row's pre-roll-forward table is retained as history, not rewritten.

**Not claimed.** That a Windows crash mid-restore is covered today — it cannot be, because
Windows restores refuse before the commit point. That directory flushing works on Windows via
`std`; it does not, and the code says so. That the guard's checkpoint leaves the file byte-identical;
it is logically state-preserving only. That the four clauses have been proven on Windows; clause
4 is a code-level refusal and clauses 1–3 are proven on Linux, with the Windows test above
designed but not yet implemented.

| | |
|---|---|
| **event** | any change to `restore_coordinated`, `RestoreGuard::acquire*`, `Durability`, `fsync_dir`, `publish_intent`, `install_staged`, or any new Windows directory-durability primitive |
| **date** | 2026-11-17 |
| **severity** | **Medium, unchanged from F-26b.** The data-integrity question is unresolved on Windows, but the current code fails closed there: it refuses rather than restore without a durable intent. The risk is that this remains a platform gap indefinitely, not that the Linux protocol has a known hole. |

## 3. The three highest-risk claims

Not by severity of consequence alone, but by **(likelihood of silent drift) ×
(consequence if it drifts)**:

1. **V-06 (TypeScript / Svelte)** — a *claim that was already wrong once*. The
   register entry therefore mandates reading the tool's **source**, not its
   metadata. Peer ranges state what a package declares, not what is possible.
2. **V-20 (model licences)** — licences change silently, upstream is under no
   obligation to announce it, and the failure is *legal*, discovered after
   shipping.
3. **V-08 / V-25 (the resource budgets)** — these are the only claims in the
   entire architecture with **no external source at all**. They are our
   assertions, and they are the ones most likely to drift because nothing will
   tell us they are wrong. Hence: measured in CI, not asserted in prose.

---

## 4. Operating rules

1. **Every ADR that rests on an external fact cites its V-ID.** A decision
   without one is either a pure design preference (fine, say so) or an
   unverified claim (not fine).
2. **Reviewers check the register, not just the diff.** A PR touching a
   registered claim must update `last verified` or explain why not.
3. **`event` triggers are checked by a human, deliberately.** A bot that
   "re-verifies" by re-fetching proves liveness, not correctness. The judgement
   — "did this actually change anything we rely on?" — must stay human.
4. **CI asserts what is machine-checkable** and nothing else: the bundled SQLite
   version (V-02), the resource budgets (V-25), the absence of heavyweight
   dependencies (V-24), the licence policy (V-20, via `cargo deny`).
5. **A claim that turns out to have been wrong gets an amendment record**, in
   the style of ADR-0005's. Wrongness is worth recording; it is how the register
   improves.
6. **This register is itself reviewed quarterly.** A register that only grows is
   a liability, not an asset.

| **V-90** | **`INTERNAL_ERROR` was produced by default rather than by an argument: routes that reached `RequestError::Refused` reported whatever landed there as a server fault** | The shape, not one mapping. `RequestError::Refused { reason: String, detail }` mapped to `-32603`, so any condition that reached it became a server fault, and two catch-alls reached it from every `DispatchError` variant while also writing `e.to_string()` into `data.reason`. Three independent causes: (1) `Err(e) => Refused { reason: e.to_string() }` on both dispatch paths, flattening 11 `DispatchError` variants; (2) `PolicyError::Denied` carried a `String` built by `ToString`, with a `"refused without a stated reason"` fallback for a case the type system made unreachable, so classifying a policy denial meant substring-matching rendered JSON; (3) `RequestError::Malformed` put serde's sentence in `data.reason`. **Previously observed:** `capability/dispatch` digest mismatch and `task/execute` sandbox refusal, both found by accident while writing tests for ADR-0051. **Newly discovered by the survey:** ten `Refused` construction sites in total; cause (2); cause (3), on the frame-decode path rather than the dispatch path; and `Credential::{Absent,Unavailable}`, `NoImplementation`, `Disabled`, `ClassEscalation`, `PolicyError::{Unavailable,AuditUnavailable,ApprovalLedgerUnavailable,InvalidSchema}` and four `DenialReason`s reaching the same flattening. **Not exhaustively provable:** whether *any* route was missed — see below. | **fixed** | 2026-10-06 | `RequestError::Refused` is **gone**. `INTERNAL_ERROR` is `RequestError::Internal { fault: InternalFault, detail }`, where `InternalFault` is a closed enum of seven variants each carrying its own argument for being unrecoverable by caller action. No default, no free-form string, and **no `_` arm** in any of the three classifiers — so a new `DispatchError` or `DenialReason` is a *compile error*, which is the outcome the old shape made impossible. `PolicyError::Denied` now carries a typed `DenialReason`, so the 17 reasons are classified exhaustively. Classified by recovery rather than variant name: sandbox and both credential variants, `PolicyError::{Unavailable,AuditUnavailable,ApprovalLedgerUnavailable}` and `DenialReason::{PolicyUnavailable,AuditUnavailable}` → `-32043`; `NoImplementation`, `ClassEscalation`, `DenialReason::{UnknownCapability,InvalidParams,DataClassExceeded}` → `-32600`; `Disabled` and the 13 remaining denials → `-32042`; `Execution`/`Verification`/`Reentrant`/`InvalidSchema` → `-32603`. **Four refusals stopped interpolating a raw error `String`** — storage and secret-store layers can return a path or a SQL fragment, so those now carry a fixed sentence and the cause stays in the server log (ADR-0051's no-OS-identifier rule extended to error text). **Deliberately unchanged:** no classification that was already correct was touched. `approval-already-consumed` and `no-grant` stay `FORBIDDEN` despite `CONFLICT` being arguable, because those words are on the wire and this work is about false `INTERNAL_ERROR`, not about re-litigating the taxonomy. **Vocabulary:** `TaskCause::Storage`/`Corrupt` split into `storage-unavailable`/`durable-state-corrupt`; `proposal-corrupt` and `approval-corrupt` unified under `durable-state-corrupt`. Both words shipped only in unreleased `main`. **Evidence:** `tests/taxonomy.rs` 10 → 14 (each class reachable for its own reason; a **real** corrupt-row fixture still `-32603`; both previously-known routes pinned; a sweep asserting no reachable refusal puts prose in `data.reason`), `tests/refusal_completeness.rs` (5 static checks on the shape). **Mutation-checked: 14 of 15 caught, 0 unobserved, 1 skipped** (a no-op pattern, reported as skipped rather than counted) — sandbox and credential classification, `NoImplementation`/`Disabled` to internal, policy flattened to internal, each denial group moved to the wrong class, a reason word changed, prose returned to `reason`, `_` fallback arm reintroduced, conflict→invalid, not-found→internal, ledger outage→internal, storage fault→environment. **Remaining, and the reason this is not "exhaustive":** the survey was static, so it can prove what the source *contains* and not what a future route will contain. What it does prove is that a future route cannot reach `INTERNAL_ERROR` without naming a fault — which is the stronger property, and the one `refusal_completeness.rs` holds in place. |
| **V-92** | **An uncertain non-idempotent side effect left the task `running` under its lease, so the next daemon restart made it retryable and the same action could be executed again** | `TaskState::NeedsVerification` was defined, documented as "a side effect may or may have occurred. Terminal until a human adjudicates", marked terminal, excluded from `claim` and from `recover()`, and stored as a legal `Running -> NeedsVerification` transition — and **no production path produced it**. Every handler did nothing when verification did not confirm. Reproduced over a real daemon with real durable state: `execute(undetermined)` -> `running`, lease held, `last_error` null; restart -> `recover()` sees `running` + a lease and returns it to `pending` (the query has **no expiry predicate**, so it reclaimed *unexpired* leases too); any worker claims it -> attempt 2; `task/propose` -> the same `write-text`, pending approval. The daemon was saying "we don't know whether it happened, so we tried again" with no human involved, at the next process start. The engine needed nothing — the state, the terminal flag, the claim/recovery exclusions and the lease-clearing fenced transition all already existed; what was missing was the decision. | **fixed** | 2026-10-06 | Introduces the decision, classified by **certainty** rather than by the adapter's outcome: established -> the existing completion path; **disproved** (`Refuted`) -> `Failed`, retryable; **unknown** + idempotent -> `Failed`; **unknown** + non-idempotent -> `NeedsVerification`. The brief's suggested `failed -> retry` row is *not reachable* for a non-idempotent capability, because `WriteTextVerifier` maps `ExecutionOutcome::Failed` to `Undetermined` — a subprocess can die after writing, so an adapter-reported failure is not evidence about the effect. **`Refuted` is retryable regardless of idempotency**, because the verifier already decided which findings make a retry safe ("only `Refuted` makes it safe") and the task layer has strictly less information. **Idempotency is read from the capability declaration**, never inferred, and an unknown capability is treated as non-idempotent — the direction that cannot duplicate an effect. **The lease is released**, which is safe only because the state is terminal; holding it would park the task on a 30s timer and hand it back to `pending`, the same defect by another route. **A lost fence maps to `CONFLICT`**, so the caller learns the *settling* was refused without retrying the execution whose status is in doubt. Two smaller corrections: the task event was logged `completed` for any non-requeue transition (the same lie the adjacent comment condemns for dead-lettering), and the execute reply now carries `uncertainty` so a client learns the task stopped from the response. **Evidence:** `tests/uncertain_outcome.rs` — 8 tests through a real daemon, real sandbox, real `WriteTextVerifier`, real restart and real fault injection at `complete-after-update-before-attempt` — plus an exhaustive decision-table test in `runtime.rs`. **Forbidden shortcuts pinned individually:** not claimable, not executable, not continuable, not proposable, not completable by a worker that still believes it holds the lease, never `pending`, never `running`, and not turned into a completion by a later worker reporting success. **Audit:** exactly one `needs-verification` event naming the state it moved to, no `completed` event for it, and a durable reason naming the capability and the certainty — with an assertion that it does **not** copy the payload that may have been written. **Mutation-checked: 10 of 10 caught, 0 unobserved, 0 skipped** — unknown+non-idempotent to `Failed`, unknown+idempotent to `NeedsVerification`, disproved to `NeedsVerification`, idempotency hardcoded true, idempotency inverted, the event-kind lie reintroduced, the fence ignored, `effect_observed` claimed true, the whole settlement bypassed (which restores the original defect), and the uncertainty hidden from the reply. **Restart:** proven across a real process restart, which is the step that used to undo everything. **Crash:** proven at the fault point inside the transition; the task is never retryable after, on either side of the transaction. **Not claimed:** the user-facing adjudication UX, and in particular that "assume it succeeded" is represented. A human adjudicating an uncertainty is not a verifier establishing a fact, and recording it as `verified = true` would put a falsehood in the audit chain — so Q-OPEN-18's open half now names that as a constraint on its design rather than leaving it implied. **Known evidence gap, recorded:** two of the four table rows have **no deterministic end-to-end producer**. `Refuted` is unreachable through the shipped adapter/verifier pair — an over-limit read fails in the helper before the verifier's independent read runs — so the remaining `Refuted` branches need the file to change between two reads, which no test can schedule. The capability crate unit-tests both verifiers' `Refuted` branches, so the verifier logic is covered; what is missing is a task-layer producer, and a test now fails if that changes silently. |

| **V-91** | **Any process that could open the local socket obtained `Actor::Human`, because the daemon asserted a human rather than establishing one** | Every handler called `local_actor()` — a function taking **no arguments** — returning `Actor::Human { user: UserId::new("local") }`. The actor model (ADR-0027) was correct; the boundary that was supposed to *produce* those actors did not exist. Authority was real and attribution was fiction: the only thing standing between a local process and full human authority was the socket's `0600` mode, a filesystem ACL that no code compared to anything. Every audit record claiming a human approved something was a claim about a file mode. Separately, `delegated_by` was `UserId::new("local")` written inline, so every model proposal's delegation chain was an assertion about a string rather than a consequence of who was authenticated. | **fixed** | 2026-10-06 | Introduces the boundary ADR-0051 records. `orxnud-platform-ipc` reads `SO_PEERCRED` at `accept` and stores it on the stream; `InstallationIdentity` reads the bound endpoint's owner once at startup (from the socket, not `geteuid`, which diverges under privilege drop); `authenticate` compares and runs **before a byte is read**, returning an `AuthenticatedPrincipal` or a refusal. **The negative finding is as important as the fix:** a raw JSON-RPC caller *cannot* forge an actor field — `Request` has no actor member, `_meta` is never read for identity, no handler reads any identity-shaped param, and declaring `actor`/`user_id`/`approver`/`delegated_by`/`granted_by`/`authorised_by` over the real socket changed nothing. That is the comfortable answer and the wrong one to stop at, because the caller obtained `Human` either way, from a constant, having proved nothing. **Structural, not arithmetic:** `AuthenticatedPrincipal` has **no "unknown" variant**, so an unauthenticated caller cannot be represented as a caller; `route` derives the `Actor` once and hands handlers the actor, not the principal, so no handler can reach the uid. `local_actor()` now has exactly one caller. Refusals use ADR-0050 by recovery — `FORBIDDEN` for a wrong peer (nothing the caller does changes it), `ENVIRONMENT_UNAVAILABLE` when no identity was established, which refuses *everyone* because "nothing to compare against" must not mean "allowed". **No detail leaks:** no uid, socket path or syscall name appears in any refusal. `UserId` stays `"local"` (what the approval digest binds, so no issued approval is invalidated) and the uid is discarded after the comparison, keeping an OS identifier out of every audit record and IPC error. **Platforms, separately:** Linux **proven** on every run — `the_accepted_peer_is_the_connected_process` reads a principal off a real accepted connection and compares it to the connecting process's own uid. Windows **fails closed** at `bind` (`Listener::Unsupported`); no identity is claimed and none is faked. Other Unix reports no identity rather than shipping an untested `getpeereid` branch. **Persisted actor is not authentication:** `proposer_json` reads back as an `Actor`, and granting nothing because the approval path re-derives the approver from the authenticated principal — `persisted-proposer-becomes-human` is caught. **Evidence:** 10 wire tests in `tests/identity.rs` (every forged field, `_meta`, restart stability, 8 concurrent clients deriving one identity, the real `orxnuctl` binary), 4 in `runtime.rs::identity_boundary` over a real socket, 1 in the platform crate. **Mutation-checked: 18 of 18 caught, 0 unobserved** — principal→Human conversion, owner comparison in both directions, unknown-installation fail-closed, uid plumbing, AI delegation binding, approver sourced from the request, persisted-proposer-as-human, restart identity, and `External`/`System`/`Ai`/`Integration`/`Scheduled` each being made grantable. **Latency:** no measurable cost; see the register note below. **Harness:** mutations ran in a throwaway worktree via `scripts/mutate.sh`, which refuses a dirty tree — a prior in-tree runner's `git checkout` discarded uncommitted work during V-89 and `mutation_harness_is_safe` (3 tests) now proves the guard. **Not claimed:** `AuthChannel::LocalInteractive` records local-and-same-owner, not a person at a keyboard; a Unix socket cannot tell a shell from a cron job, nothing depends on it, and no policy rule reads it. `SO_PEERCRED` reports a user, not a session. **Unchanged:** task state, claim/lease, approval expiry and replacement, continuation, observation, disclosure, provider identity matching, capability declarations, sandboxing, resource limits, and every approval digest. **Latency, measured not asserted:** the daemon serves one request per connection and closes, so per-request and per-connection are the same number and the identity check is paid on every request. Best-of-three over 3000 request round trips, release build, same host, alternating between this commit and its parent in isolated worktrees: **63.8µs / 64.7µs / 68.3µs with** the boundary against **65.3µs / 65.5µs / 68.2µs without**. The distributions overlap in both directions, so the honest claim is that **one `getsockopt` per connection is not distinguishable from noise** on a ~65µs path — not that it is free. V-25's latency/RSS budget is **not** re-proven by this entry. |
| **K.1** | **A capability verifier could return `Refuted` for an execution that did not report success, and `Refuted` is the only verification finding that becomes `EffectStatus::NotPerformed` — the one status `recover()` reads as "a repeat cannot duplicate anything"** | Two producers could issue a retry permission without a warrant, and both are now closed **at their source**, not in recovery. (1) *The sandbox half.* `BwrapRunner::run`'s cgroup-membership check gives up **after** `spawn_supervisor` returned, but reported the same `ExecutionStatus::Refused` as the five refusals decided before a process exists; the status carried no phase, so `SandboxExecutionBackend::execute` was obliged to read it as `SandboxRefusal::nothing_attempted`, the journal as `Denied`, and the ledger as `not-performed`. `ExecutionStatus::Abandoned` now reports "a process existed and the runner could not vouch for the run", and gate G2 rule (g) fails the build if any in-tree `SandboxRunner` constructs a pre-spawn-only status after a spawn. (2) *The verifier half.* `VerificationOutcome::Refuted` → `certainty_of` → `Certainty::Disproved` → `EffectStatus::NotPerformed`, via two code paths that never consulted `ExecutionOutcome`. A capability that failed or went silent may still have produced its effect — a sandboxed helper writes its file and is *then* stopped at the deadline — so "I looked and it is not there" and "I never got to look" are the same sentence. `Verifier::verify` now states the admissibility rule ("`Verified` and `Refuted` are admissible only against a `Succeeded` execution") and `admit_verification` enforces it at the single production `verify` call site, over all nine `ExecutionOutcome` x `VerificationOutcome` cells with no wildcard, so a new variant on either enum breaks the build there. `Certainty`, `EffectStatus`, `TaskState`, `recover()` and its predicate are all unchanged. **Evidence:** the verifier mutation (`Unknown` execution → `Refuted`, one line in `WriteTextVerifier`) reproduces the whole chain with all 1647 tests green — real daemon, real bubblewrap, real non-idempotent `filesystem/write-text`, a real file on disk, `not-performed` + task `pending` + a second worker claiming `attempt 2`. After the fix the identical mutation is inert, and disabling the enforcement instead fails 7 invariant tests across three crates. **Historical rows:** no migration and no prose matcher; a genuine pre-start refusal and a post-start give-up are not structurally separable, and the verifier half of the exposure is zero because no verifier in this repository's history has ever had a `Refuted` arm reachable outside its `Succeeded` arm. Decision recorded at `task_repo.rs` beside the predicate. **Scope boundary, and it is the important part:** what is mechanically enforced is the **relationship between execution standing and what a verifier may claim**. The verifier's *world claim* remains the capability author's responsibility — after admission, a `Succeeded + Refuted` is trusted, exactly as V-92 chose to trust it. A claim in an inadmissible frame is now impossible; a wrong claim in an admissible frame is a semantic error in a capability, caught by reviewing that capability. This row is therefore a statement about the *shipped, in-tree* execution path, not a proof that no implementation of the public `SandboxRunner` can misreport a phase; the trust that carries is the extension model's own (§2.1, host-side execution is **core trust**, and untrusted code reaches the host only as a Tier-1 `Subprocess` capability that *consumes* a runner rather than supplying one). **Not claimed:** that any refutation is independently confirmed; that a third-party runner cannot misreport a phase; and that the `Undetermined { reason }` a refusal carries is durable — it is currently unread in production, which is observability debt rather than a safety gap. | **event:** any change to `ExecutionOutcome`, `VerificationOutcome`, `ExecutionCertainty`, `EffectStatus`, `recover()`'s predicate, `SandboxRunner`, or `Verifier`; and on any new capability shipping a `Refuted` branch | 2026-10-08 | **High.** Silent drift means a non-idempotent effect that may already exist becomes claimable with no human involved, while the journal records `Uncertain` beside a ledger reading `not-performed`. |

| **V-93** | **A reservation outcome could not be distinguished from a failure, so a refused dispatch and an already-done dispatch shared one representation** | `TaskRepository::reserve_effect` used `INSERT OR IGNORE`, which resolves a primary-key collision, a NOT NULL failure and a CHECK failure identically: the row is skipped and the statement reports zero rows. `Ok(None)` therefore meant both "this key is already reserved" (the caller's signal *not* to dispatch) and "this reservation was invalid". An invalid reservation reported as a duplicate looks like work already done. The production operation also accepted a zero-row state change as success. | **fixed** | 2026-10-08 | Replaced with a plain `INSERT`, identifying the duplicate by SQLite extended code `SQLITE_CONSTRAINT_PRIMARYKEY` rather than by substring-matching a message, and refusing a zero-row state change in the production path too, so `None` is now unambiguously "already reserved". **Evidence:** `crates/orxnud-task/tests/v94_reproduction.rs` — the assertions are about *observable durable state* (a row that exists, an event that was or was not written) rather than about an error variant, so each compiles and **fails** against the defective implementation. Also pinned there: absence of a task or of an approval is a refusal and not an empty proposal or an execution; a spent approval is a refusal and not a second execution; the reservation outcomes are exactly two and neither is an error; and every `execution_begun` and `action_proposed` event is cross-checked against the durable state it claims. |
| **V-94** | **The five audited defects had no reproduction, so each fix was argued rather than demonstrated** | The Phase 0 discipline requires every finding to be reproducible against the unmodified code before it is fixed, and the reproductions did not exist in the tree. A defect argued from reading is a defect that can be argued away the same way. | **fixed** | 2026-10-08 | Phase 0 reproductions exist in `crates/orxnud-task/tests/v94_reproduction.rs`, written against **observable durable state** specifically so that each one compiles and fails pre-fix rather than failing to build. This entry records the *discipline*, and the five findings it covers are recorded under V-93, V-95 and V-97; what V-94 guarantees is that each of those has a test that fails without the fix. |
| **V-95** | **`TaskRepository::tx` was documented as beginning an IMMEDIATE transaction while behaving otherwise, so two writers could both decide and only one write** | The docs claimed `IMMEDIATE` and explained, correctly, why it is required; the implementation took the lock *after* reading the state it was deciding on, so a decision could be made against state another writer was in the middle of changing. That is the classic read-then-decide race, and its visible symptom was a competing state change surfacing as an unclassifiable SQLite busy error instead of a refusal. | **fixed** | 2026-10-08 | The write lock is now taken **before** the deciding read, and `DEFERRED` versus `IMMEDIATE` is asserted to differ in exactly that way. **Evidence, in two files separated by subject.** `v95_atomicity.rs` proves the atomicity boundary *by what survives a failure*: the window baseline commits state, authority and event together; a failure at the first write, after the state mutation, or after the event leaves no mutation and no event; a task refused by a failed attempt is still fully retryable; a failure inside `propose_action` leaves neither proposal nor state change. `v95_concurrency.rs` proves what happens when two writers *meet*: a competing state change is a classified refusal on both the lease path and the proposal path; two workers racing one approval never both execute, verified over many runs; two and then four recoveries racing settle each orphan exactly once; recovery racing a claim leaves exactly one owner; a competing cancellation makes the contender wait and then see the new state. |
| **V-96** | **The platform-boundary gate G3 matched raw text, so a comment could switch it off and seven of nine `cfg` spellings — every nested one — were invisible** | G3 originally classified source by pattern-matching the raw file. That has three consequences, all demonstrated by the reproductions in `scripts/gate-selftest.py`: (1) a `//` comment containing a platform key satisfied the gate, because the matcher did not know what a comment was; (2) `cfg(all(unix, target_os = "linux"))`, `cfg(any(test, unix))` and predicates split across lines were not recognised as platform predicates at all, because only the outermost key was read; (3) the gate was therefore satisfiable by text that did not compile as a platform branch at all — the definition of a gate that gives false confidence. | **partially fixed** | 2026-10-10 | Gate G3 now reads source lexically before classifying it: `scripts/rustscan.py:58-176` (`code_mask`) is a Rust lexer covering nested block comments, `r#"…"#`/`br`/`cr` raw strings, escaped strings, and the char-literal-vs-lifetime ambiguity; `:317-344` (`predicate_keys`) blanks string values and extracts keys at any nesting depth; `:419-453` (`_eval_test_only`) evaluates `not`/`all`/`any` structurally, so `cfg(any(test, unix))` is correctly *not* test-only. The gate is now self-tested by **G13** (`scripts/gate-selftest.py`), which invokes the real `scripts/ci-gates.sh` over temporary fixture trees and asserts the process exit code — including must-fail adversarial rewrites (comment moved, test module renamed, attribute reformatted across lines, predicate split one key per line and nested three deep, fully qualified paths, re-exported aliases, associated-function import used bare, a minting call in a nested production module) and four must-pass cases in the other direction (a local variable named `target_os`, a parameter named `windows`, a field named `target_arch`, a block comment describing a platform predicate). Introduced by commit `7bf9da8`. **Evidence:** 60+ self-test cases across `G2D_CASES`, `G3_CASES`, `DRIFT_CASES`, `G2D_TRANSFORMS`, `G3_TRANSFORMS`, `G3_LEGITIMATE_TRANSFORMS`. **Not fully closed, recorded here rather than hidden:** the platform-API half of G3 still matches paths *literally* (`rustscan.py:387-400`), so importing the path once under an alias defeats it — `use std::env::consts as host; … host::OS` and `use std::os; … os::unix::fs::PermissionsExt` both pass G3 today. G3 also does not scan `include!`d or `OUT_DIR`-generated files, and exempts every crate whose path matches `orxnud-platform-*` (`gate_policy.py:410,418`) and all code outside `crates/` (`production_sources`, `gate_policy.py:52-57`). **Reconciliation note:** this row previously read `*(undefined)*` and asserted that no definition of V-96 existed in `docs/`, the commit history, or the tree. That was incorrect; the definition is `08-testing-engineering-standards.md` (row `cfg(target_os)` gate) and the implementation is `7bf9da8`. The row was rewritten from recovered evidence on 2026-10-10. **Status is `partially fixed`, not `fixed`,** because the aliasing bypass above is open. |
| **V-97** | **Two identity defects let one execution identity produce two governed proposals, and let an unresolved side effect be invisible to recovery** | (1) `task_proposals` carried no uniqueness on the execution identity — only the surrogate `proposal_id`, minted as `p-{task_id}-{milliseconds}` — so two proposals for one identity could exist and an approval would then choose between work that should have been one. (2) `execute_proposal` reserves the effect *before* dispatching, because a record made afterwards cannot describe a crash; but a `dispatch()` that returned `Err` left that reservation behind, and no row in the table exposed it, so recovery could not see an effect that might already exist. | **fixed** | 2026-10-08 | (1) A unique key on the execution identity, kept distinct from the existing approval-consumption key so the two produce two *different* refusals rather than colliding — the two-unique-keys case is itself a test. A retry of the same step on a new attempt is still representable; concurrent proposals for one identity produce exactly one winner; equivalent pre-existing duplicates reconcile to one and are recorded, while conflicting ones stop the migration without touching anything; distinct identities are never conflicts. (2) No row in any state table hides an unresolved effect from recovery: re-proposal cannot release the lease under an unresolved effect, recovery settles an interrupted execution the worker could not re-propose, a resolved effect is no longer what refuses the next proposal, and a stale row from an earlier attempt does not block the retry. **Evidence:** `crates/orxnud-task/tests/v97_proposal_identity.rs` and `crates/orxnud-task/tests/v97_effect_visibility.rs`. Migration 12 preserves approval-consumption state across the change. |
| **V-89** | **Every expected refusal on every task route was reported as `INTERNAL_ERROR` or as `INVALID_REQUEST`, so a client could only string-match English to work out what had happened** | Four independent breaks in one chain. (1) `From<TaskRepoError> for EngineError` collapsed `NotFound`, `NoSuchProposal`, `AlreadyExists`, `ProposalNotInState` and `InvalidComposition` into `EngineErrorKind::InvalidInput`, discarding the store's distinctions at the crate boundary. (2) `TaskService` turned an `EngineError` into `TaskFault::Engine(String)`, dropping the kind, so `task_fault()` had nothing to classify with. (3) `task_fault()` mapped `TaskFault::Engine` *and* `TaskFault::Stopped` to `RequestError::Refused`, which maps to `INTERNAL_ERROR`. (4) Separately, all ~26 direct `RequestError::Declined` sites mapped to `INVALID_REQUEST`, conflating absent / taken / unauthorised / unconfigured, and `RequestError::Invalid` put prose in the machine-readable `data.reason`. Reproduced against a real daemon over a real socket: a wrong-state `task/propose` answered `-32603` / `reason: "internal"`, and a missing provider the same — pointing the reader at a bug report when the remedy was `doctor` or `configure`. A fifth defect surfaced during the fix: `TaskRepository::propose_action()` read the schema-nullable `lease_holder` as `String`, so for any task holding no lease the read failed `Invalid column type Null at index: 1` and the state check beneath it never ran — silently converting a conflict into a storage failure. It survived because every existing test proposed while holding a lease, where the column is non-null: the suite's *shape*, not its assertions, was the reason. | **fixed** | 2026-10-06 | Introduces `TaskCause` (store → engine), `TaskFault::Engine { cause, detail }` (engine → service) and `RequestError::{NotFound, Conflict, Forbidden, Unavailable, InvalidInput}`, mapping to four codes in the server-reserved band: `-32040` not found, `-32041` conflict, `-32042` forbidden, `-32043` environment unavailable. The property asserted is one sentence — **INTERNAL_ERROR means nothing the caller did can change the outcome** — and `task_fault()` has no fallback arm that dumps an unrecognised fault there, so an unclassifiable path now fails the tests rather than the reader's log. Codes are grouped by *recovery*, so all wrong-state refusals share `-32041` and the actionable distinctions travel in `data.reason`, which is now always a stable word with the sentence in `data.detail` (and `None` where the reason already is the refusal). `ClaimRefusal` is the case that makes this load-bearing: coarse `not-claimable` versus specific `not-found`, same code, different recovery. **Evidence:** `crates/orxnud-daemon/tests/taxonomy.rs`, 10 tests over a real socket — each class, the reason-word shape, redaction, a claim race and an approval race. Each defect reproduced against the real store before any edit; the full before/after table is in ADR-0050. **Mutation-checked: 11 of 13 mutations fail at least one test** -- every reachable `TaskCause` → class mapping, the `ProviderRefused` code, the `Stopped` mapping, the specific-claim-reason, the reason/detail split, and both halves of the `lease_holder` fix (the nullability *and* the comparison). **Two mutations are not caught, and the reason is worth more than the count:** `TaskRepoError::{NotFound, NoSuchProposal}` and `AlreadyExists` reach `TaskCause` **zero times across the whole workspace suite**, measured with an instrumented `From` rather than assumed -- every route that could observe them checks existence first and answers `RESOURCE_NOT_FOUND` or `CONFLICT` directly. They are kept because a `From` impl should be total and correct, and the same measurement is why `TaskCause::NotFound` is pinned by a unit test rather than a socket test. Recorded as unobserved rather than omitted. **Boundary, pinned:** `task/continue` and `task/ai-propose` check for a provider before they look at the task, so a providerless daemon answers `ENVIRONMENT_UNAVAILABLE` even for a task that does not exist — deliberate, since the dependency is missing either way and the alternative would imply the task exists. **Not claimed:** no task-state, approval, continuation, observation, disclosure, authorization, sandbox or provider semantics changed, successes are byte-identical, and no new dependency, cross-crate error enum, or string matching on error text was introduced; `no_refusal_carries_content_a_host_path_or_a_credential` checks that no SQL text, host path, credential or content reaches a refusal. The `propose_action` nullability fix is a **defect fix in its own right** and would have been worth doing alone. |
