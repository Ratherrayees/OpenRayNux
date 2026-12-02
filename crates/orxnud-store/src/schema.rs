// Modified by OpenRayNux contributors.
//! The Phase 2 schema: tasks, leases, attempts, effects, approvals, events,
//! schedules and the fire ledger.
//!
//! # Where these tables come from
//!
//! Every table here is required by something already written down, not by this
//! phase's convenience:
//!
//! | Table | Required by |
//! |---|---|
//! | `tasks` | ADR-0028 (`critical` region, task engine is the only writer), ADR-0007 |
//! | `task_attempts` | ADR-0029 TP-11 ("carries its last error, is surfaced"), ADR-0007 observability |
//! | `task_effects` | ADR-0029 TP-12 ("every externally-visible effect either has a recorded result or leaves the task in a state that says unknown"), ADR-0007's dedupe row |
//! | `task_approvals` | ADR-0029 TP-6 ("an approval is single-use, expires, and is bound to a specific action digest — never carried forward") |
//! | `task_events` | ADR-0028 invariant 6 ("every state transition is observable — via the audit journal or the event log, never by inspecting a table after the fact") |
//! | `schedules` | ADR-0021 ("schedules are persisted, and every schedule carries a timezone and a misfire policy as data") |
//! | `schedule_fires` | ADR-0029 TP-8 (`UNIQUE(schedule_id, fire_time)`), ADR-0021 decision 3 |
//! | `database_identity` | The pre-migration snapshot provenance check: a snapshot has to be shown to belong to *this* database before it is adopted as its recovery point (verification register V-100) |
//!
//! # What is deliberately NOT here
//!
//! * **No `task_checkpoints`.** ADR-0007 sketches it but its own rationale says
//!   step-level replay is not needed ("Nobody needs step-level replay"). Creating
//!   it now would be an empty table plus a promise we have not scoped.
//! * **No separate `dedupe` table.** ADR-0007 lists one, but `task_effects` has
//!   `idempotency_key` as its primary key and therefore *is* the dedupe ledger.
//!   Two tables that must agree are a bug waiting to happen.
//! * **No tables for health, jobs, learning, messaging, memories, providers, MCP
//!   servers, or UI preferences.** Phase 2 is the task layer; those regions are
//!   classified in ADR-0028 but their arrival is not this phase.
//! * **No credentials, ever.** ADR-0028 invariant 4. Nothing here stores a
//!   secret; only `secret_ref` pointers would ever point into the OS keyring.
//!
//! # Why the CHECK constraints matter
//!
//! Each `CHECK` encodes an invariant the engine relies on, so a bug that violates
//! it fails at the storage layer with a named constraint rather than producing a
//! row that silently misbehaves later. Concretely:
//!
//! * `tasks.state IN (...)` — the state vocabulary is closed, and it is exactly
//!   the vocabulary the conformance suite's TP-7 verifier accepts. If a new state
//!   is added to the domain and not here, the insert fails loudly.
//! * `tasks: (lease_holder IS NULL) = (lease_expires_at_ms IS NULL)` — a lease is
//!   an indivisible pair. A holder with no expiry could never be fenced (TP-5),
//!   which is the exact bug ADR-0032 found in `apalis-sqlite`.
//! * `task_effects: (status = 'pending') = (resolved_at_ms IS NULL)` — an effect
//!   is either reserved-and-unresolved or resolved. "Resolved but stamped with no
//!   time" is TP-12's failure mode.
//! * `schedule_fires` primary key `(schedule_id, fire_time_ms)` — this *is* the
//!   TP-8 exactly-once mechanism. It is the schema, not an application check.
//!
//! # Determinism
//!
//! Migrations are applied in ascending version order, each in its own
//! transaction, recorded in `schema_meta`, and are `IF NOT EXISTS`-shaped so a
//! re-run is a no-op. There is no data-dependent branching and no timestamp in
//! the SQL, so the same starting version always produces the same schema.

/// The states the `tasks.state` column accepts.
///
/// Deliberately identical to `is_known_state` in the conformance harness's TP-7
/// verifier. If these two lists ever diverge, TP-7 starts accepting rows the state
/// machine considers impossible — or rejecting ones it does not — so there is a
/// test asserting they are the same set.
pub const TASK_STATES: &[&str] = &[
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
];

/// The effect statuses the `task_effects.status` column accepts.
///
/// `unknown` is the TP-12 answer. `not-performed` is distinct from `unknown`
/// because "definitely did not happen" and "may have happened" are different
/// facts and only one of them is safe to retry.
pub const EFFECT_STATUSES: &[&str] = &["pending", "observed", "unknown", "not-performed"];

/// The misfire policies the `schedules.misfire_policy` column accepts.
pub const MISFIRE_POLICIES: &[&str] = &[
    "fire-all",
    "fire-once",
    "fire-next-only",
    "skip-if-older",
    "pause",
];

/// The provenance table: the identity of *this* database.
///
/// # Why it exists
///
/// A pre-migration snapshot is **adopted** from the canonical path
/// (`<db>.pre-migration.bak`) rather than taken afresh, because it may be the
/// only good copy of a database whose last migration failed. What the adoption
/// has to establish is that the file is a snapshot *of this database* — and a
/// file that is merely a **valid database** does not say that. A complete,
/// healthy SQLite database belonging to something else passes every structural
/// check the store makes, and adopting it means the recovery obligation points at
/// another installation's data, and the restore that follows installs that data
/// over this database.
///
/// So the database says what it is: one row, one value, minted when the database
/// first comes under the store's care and carried by every copy the store takes
/// of it.
///
/// # Why it is not a migration
///
/// It is not part of the versioned schema and deliberately does not appear in
/// `schema_meta`. A migration changes the *shape* of the database, is applied in
/// order, and is recorded; this is a property of the *instance*, it is created
/// before the first snapshot is taken, and a database that has never been
/// migrated still needs one. Putting it in the migration sequence would make the
/// identity of a database depend on which migrations had run — and the snapshot
/// that has to carry the identity is taken *before* any of them run.
///
/// # The singleton key
///
/// `singleton` is the primary key and is constrained to `1`, so the table holds
/// exactly one row. That is not decoration: the row is inserted with
/// `ON CONFLICT DO NOTHING`, and a table that could hold two rows would let a
/// concurrent creator insert a second identity beside the first.
pub(crate) const DATABASE_IDENTITY_DDL: &str = r#"
CREATE TABLE IF NOT EXISTS database_identity (
    singleton     INTEGER NOT NULL PRIMARY KEY CHECK (singleton = 1),
    id            TEXT    NOT NULL CHECK (length(id) > 0),
    created_at_ms INTEGER NOT NULL
);
"#;

/// `tasks` plus `task_attempts`. One migration, one transaction.
///
/// Split out from the effects/approvals migration only so that a rollback of a
/// later feature cannot take the task table with it.
pub(crate) const MIGRATION_TASKS: &str = r#"
CREATE TABLE IF NOT EXISTS tasks (
    id                     TEXT    NOT NULL PRIMARY KEY,
    kind                   TEXT    NOT NULL,
    state                  TEXT    NOT NULL,
    priority               INTEGER NOT NULL DEFAULT 0,
    payload                TEXT,
    idempotent             INTEGER NOT NULL,
    effect_observed        INTEGER NOT NULL DEFAULT 0,
    attempts               INTEGER NOT NULL DEFAULT 0,
    max_attempts           INTEGER NOT NULL,
    lease_holder           TEXT,
    lease_expires_at_ms    INTEGER,
    run_after_ms           INTEGER NOT NULL DEFAULT 0,
    catch_up               INTEGER NOT NULL DEFAULT 0,
    last_error             TEXT,
    cancel_requested_at_ms INTEGER,
    schedule_id            TEXT,
    fire_time_ms           INTEGER,
    created_at_ms          INTEGER NOT NULL,
    updated_at_ms          INTEGER NOT NULL,
    completed_at_ms        INTEGER,
    dead_lettered_at_ms    INTEGER,

    -- The state vocabulary is closed, and identical to the one the TP-7 power-loss
    -- verifier accepts.
    CHECK (state IN (
        'pending','running','waiting-for-user','waiting-for-external','paused',
        'cancelled','completed','failed','dead-lettered','needs-verification',
        'awaiting-next-step'
    )),

    -- A lease is an indivisible pair. A holder with no expiry could never be
    -- fenced, which is precisely the bug ADR-0032 found in `apalis-sqlite`.
    CHECK ((lease_holder IS NULL) = (lease_expires_at_ms IS NULL)),

    -- Retry budget and counters cannot be negative, and a task always has at
    -- least one attempt available.
    CHECK (attempts >= 0),
    CHECK (max_attempts >= 1),
    CHECK (effect_observed IN (0, 1)),
    CHECK (catch_up IN (0, 1)),

    -- Only a terminal-failure state carries a dead-letter timestamp.
    CHECK ((state = 'dead-lettered') = (dead_lettered_at_ms IS NOT NULL)),

    -- `catch_up` is a claim about how the run came to exist; it is only
    -- meaningful for a scheduled firing.
    CHECK ((schedule_id IS NULL) = (fire_time_ms IS NULL))
);

-- The claim query. Partial, so the index contains only claimable rows: a table of
-- a million completed tasks must not cost a million index entries on every claim.
CREATE INDEX IF NOT EXISTS idx_tasks_claimable
    ON tasks (priority DESC, created_at_ms ASC, id ASC)
    WHERE state = 'pending';

-- Recovery scans for leases to reclaim.
CREATE INDEX IF NOT EXISTS idx_tasks_leased
    ON tasks (state, lease_expires_at_ms)
    WHERE lease_holder IS NOT NULL;

-- `schedule_id` is intentionally NOT a foreign key to `schedules`. The schedule
-- table arrives in a later migration of this same phase, and a firing must remain
-- readable even if its schedule is later removed -- an audit row that vanishes
-- with its parent is worse than a dangling reference.
CREATE TABLE IF NOT EXISTS task_attempts (
    task_id       TEXT    NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    attempt_no    INTEGER NOT NULL,
    worker        TEXT    NOT NULL,
    started_at_ms INTEGER NOT NULL,
    finished_at_ms INTEGER,
    outcome       TEXT,
    error         TEXT,
    actor_label   TEXT,
    PRIMARY KEY (task_id, attempt_no)
);
"#;

/// `task_effects` and `task_approvals`.
///
/// Two tables in one migration because they are the two halves of the same
/// obligation: what a task was allowed to do (approval), and what it actually did
/// (effect). Splitting them would let an effect exist with no approval record for
/// the attempt that produced it.
pub(crate) const MIGRATION_ACCOUNTING: &str = r#"
-- The side-effect ledger (TP-12).
--
-- `idempotency_key` is the primary key, which makes this table *also* the dedupe
-- ledger ADR-0007 asked for: reserving a key twice is impossible, so a retry of
-- the same logical step cannot dispatch a second external call.
CREATE TABLE IF NOT EXISTS task_effects (
    idempotency_key TEXT    NOT NULL PRIMARY KEY,
    task_id         TEXT    NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    attempt_no      INTEGER NOT NULL,
    step_key        TEXT    NOT NULL,
    status          TEXT    NOT NULL,
    detail          TEXT,
    reserved_at_ms  INTEGER NOT NULL,
    resolved_at_ms  INTEGER,

    CHECK (status IN ('pending','observed','unknown','not-performed')),

    -- An effect is either reserved-and-unresolved or resolved. "Resolved but not
    -- stamped" is exactly the TP-12 hole.
    CHECK ((status = 'pending') = (resolved_at_ms IS NULL))
);

CREATE INDEX IF NOT EXISTS idx_task_effects_task
    ON task_effects (task_id, attempt_no);

-- Per-attempt approvals (TP-6).
--
-- The primary key is (task_id, attempt_no), NOT (task_id). That is the whole
-- mechanism: a retry increments `attempt_no`, so it cannot read the previous
-- attempt's approval row even if the digest would otherwise match. Carrying an
-- approval forward is not prevented by a check that could be bypassed -- it is
-- structurally impossible.
-- A governed action requested by a task, awaiting a human decision.
--
-- ADR-0038. A *proposal* is "this action is being requested"; an approval is "this
-- action has been authorised" and lives in `task_approvals`. They are deliberately
-- different tables and deliberately not the same row with a nullable digest: collapsing
-- them would make "the task asked" and "permission was granted" indistinguishable in
-- the audit trail, which is the distinction the trail exists to preserve.
--
-- `proposer` and `authority_root` are stored so the exact actor can be reconstructed
-- at execution time without re-deriving it from anything transient. Note what is NOT
-- here: the worker. The lease holder is execution ownership, and storing it beside the
-- proposer is how a task lease would quietly become an authority token (V-71).
--
-- One proposal per execution identity — `UNIQUE (task_id, step_no, attempt_no)`. Because a
-- human wait is not a retry, the attempt that asked is the attempt that may execute.
--
-- **That UNIQUE does not exist in this `CREATE TABLE`, and did not for seven versions.**
-- It arrives as a separate index in migration 14 (V-97). The reason it is not here is
-- worth stating, because this comment used to claim the constraint was part of this
-- table's definition and it was not: `step_no` itself is not a column here either — it is
-- added by `ALTER TABLE` in migration 7 — so the identity did not exist to be constrained
-- when this table was created. Migration 8 then dropped the `UNIQUE (task_id, step_no)`
-- that migration 7 had created, correctly, because a per-step key cannot represent a
-- retry; and its replacement was left non-unique, which is where the invariant was left
-- unenforced until V-97.
--
-- Kept in step with `task_attempts` (migration 9) and `task_approvals` (migration 10),
-- which both carry exactly this key as their `PRIMARY KEY`.
CREATE TABLE IF NOT EXISTS task_proposals (
    proposal_id    TEXT    NOT NULL PRIMARY KEY,
    task_id        TEXT    NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    attempt_no     INTEGER NOT NULL,
    capability     TEXT    NOT NULL,
    target         TEXT,
    params         TEXT    NOT NULL,
    proposer       TEXT    NOT NULL,
    authority_root TEXT,
    created_at_ms  INTEGER NOT NULL,
    status         TEXT    NOT NULL,
    decided_at_ms  INTEGER,
    CHECK (status IN ('pending', 'approved', 'rejected', 'expired'))
);

CREATE TABLE IF NOT EXISTS task_approvals (
    task_id        TEXT    NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    attempt_no     INTEGER NOT NULL,
    digest         BLOB    NOT NULL,
    capability     TEXT    NOT NULL,
    target         TEXT,
    params         TEXT    NOT NULL,
    issued_at_ms   INTEGER NOT NULL,
    expires_at_ms  INTEGER NOT NULL,
    consumed_at_ms INTEGER,
    PRIMARY KEY (task_id, attempt_no)
);
"#;

/// The transition log (ADR-0028 invariant 6).
///
/// Append-only. `AUTOINCREMENT` rather than a bare rowid so sequence numbers are
/// **monotonic and never reused**: a log that reuses a sequence number after a
/// delete makes "what happened after event 41" unanswerable.
pub(crate) const MIGRATION_EVENTS: &str = r#"
CREATE TABLE IF NOT EXISTS task_events (
    seq         INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id     TEXT,
    at_ms       INTEGER NOT NULL,
    kind        TEXT    NOT NULL,
    from_state  TEXT,
    to_state    TEXT,
    worker      TEXT,
    attempt_no  INTEGER,
    detail      TEXT
);

CREATE INDEX IF NOT EXISTS idx_task_events_task ON task_events (task_id, seq);
"#;

/// `schedules` and the `schedule_fires` ledger.
pub(crate) const MIGRATION_SCHEDULES: &str = r#"
CREATE TABLE IF NOT EXISTS schedules (
    id              TEXT    NOT NULL PRIMARY KEY,
    cron            TEXT    NOT NULL,
    timezone        TEXT    NOT NULL,
    misfire_policy  TEXT    NOT NULL,
    misfire_minutes INTEGER,
    catch_up_cap    INTEGER NOT NULL,
    enabled         INTEGER NOT NULL,
    authorised_by   TEXT    NOT NULL,
    last_fired_ms   INTEGER,
    created_at_ms   INTEGER NOT NULL,
    updated_at_ms   INTEGER NOT NULL,

    CHECK (misfire_policy IN ('fire-all','fire-once','fire-next-only','skip-if-older','pause')),
    CHECK (enabled IN (0, 1)),
    CHECK (catch_up_cap >= 0),

    -- The threshold is present exactly when the policy needs one.
    CHECK ((misfire_policy = 'skip-if-older') = (misfire_minutes IS NOT NULL))
);

-- The TP-8 exactly-once mechanism, expressed as the primary key rather than as a
-- unique index added later: a duplicate fire is unrepresentable, so an insert cannot
-- succeed twice even across a crash, because SQLite serialises writes.
CREATE TABLE IF NOT EXISTS schedule_fires (
    schedule_id   TEXT    NOT NULL REFERENCES schedules(id) ON DELETE CASCADE,
    fire_time_ms  INTEGER NOT NULL,
    catch_up      INTEGER NOT NULL,
    task_id       TEXT,
    created_at_ms INTEGER NOT NULL,
    PRIMARY KEY (schedule_id, fire_time_ms),
    CHECK (catch_up IN (0, 1))
);

CREATE INDEX IF NOT EXISTS idx_schedule_fires_task ON schedule_fires (task_id);
"#;

/// Durable security state: the audit journal and the spent-approval ledger.
///
/// Two tables, and the constraints *are* the mechanisms:
///
/// * `audit_log` — `seq INTEGER PRIMARY KEY`. Two writers cannot claim one
///   position, so a stale chain head fails loudly at insert rather than
///   silently forking the journal. `record` holds the canonical bytes the chain
///   hashed; `prev_hash` and `record_hash` are that computation's inputs and
///   result, stored so a reload can re-verify without reimplementing BLAKE3
///   chain assembly anywhere else.
/// * `spent_approvals` — `digest BLOB PRIMARY KEY`. Single-use is then an
///   `INSERT` that either lands once or fails with a uniqueness violation, which
///   is atomic by construction. A `SELECT`-then-`INSERT` pair would not be.
///
/// `audit_log` carries no column for a secret: the record type has no field that
/// could hold one, and `secret_ref` is a name.
pub(crate) const MIGRATION_SECURITY_STATE: &str = r#"
CREATE TABLE IF NOT EXISTS audit_log (
    seq         INTEGER NOT NULL PRIMARY KEY,
    prev_hash   BLOB    NOT NULL,
    record_hash BLOB    NOT NULL,
    record      TEXT    NOT NULL,
    CHECK (length(prev_hash) = 32),
    CHECK (length(record_hash) = 32)
);

CREATE TABLE IF NOT EXISTS spent_approvals (
    digest          BLOB    NOT NULL PRIMARY KEY,
    consumed_at_ms  INTEGER NOT NULL,
    CHECK (length(digest) = 32)
);
"#;

/// The SQL for every Phase 2 migration, in the order it must be applied.
///
/// Concatenated into [`crate::migration::MIGRATIONS`] at compile time so there is
/// exactly one place a table can be created.
#[cfg(test)]
pub(crate) const MIGRATION_SQL: &[(&str, &str)] = &[
    ("tasks", MIGRATION_TASKS),
    ("task_accounting", MIGRATION_ACCOUNTING),
    ("task_events", MIGRATION_EVENTS),
    ("schedules", MIGRATION_SCHEDULES),
    ("security_state", MIGRATION_SECURITY_STATE),
];

// ---------------------------------------------------------------------------
// Bounded linear composition: durable representation only (stage 2)
// ---------------------------------------------------------------------------
//
// # What this migration adds, and what it deliberately does not
//
// Columns and one table, so the durable model can *represent* a sequence of governed
// steps. Nothing reads them yet: claim, lease, proposal, approval and execution behave
// exactly as they did at stage 1. A task created after this migration still takes one
// action, because `max_steps` defaults to 1.
//
// # Why existing rows are backfilled from `attempts` rather than from 1
//
// The obvious default -- `step_no = 1` for every existing row -- is wrong, and not
// harmlessly so. A task may already hold several proposals, one per attempt, and
// `UNIQUE (task_id, step_no)` would then fail to apply to a perfectly valid database.
//
// Today `attempt_no` *is* the logical step identity: each claim opens an attempt, each
// attempt may propose once, and a task that has been claimed three times has three
// governed steps' worth of history. So the faithful mapping is `step_no := attempt_no`,
// and it is derived from the existing creation semantics rather than guessed.
//
// The same reasoning fixes the task counters:
//
//   max_steps       = max(attempts, 1)
//   steps_completed = max(attempts, 1) when the task is Completed, else 0
//
// so a finished task reads as "N of N steps done" and an unfinished one as "0 of N", with
// no task ever claiming to have completed more steps than it was allowed. A task with no
// attempts yet is `0 of 1`, which is exactly a fresh single-step task.
//
// # Traps
//
// * `ALTER TABLE ... ADD COLUMN` cannot add a CHECK constraint in SQLite, so the new
//   counters carry no `>= 0` guarantee the way `attempts >= 0` does. That is deferred to
//   stage 3, which is where anything first writes these columns; it needs a trigger or a
//   write-path check, and adding one here would enforce behaviour in a stage meant to
//   change none.
// * `ALTER TABLE` is not `IF NOT EXISTS`-shaped. Idempotency comes from the runner, which
//   applies each version once and records it in `schema_meta`.
// * Fresh and migrated databases converge, because migration 2 still creates `tasks`
//   without these columns and migration 7 adds them either way.
///
/// The correction to [`MIGRATION_COMPOSITION`].
///
/// # What stage 2 got wrong
///
/// It treated `attempt_no` as the step identity, backfilling `step_no := attempt_no` and
/// declaring `UNIQUE (task_id, step_no)`. Both are wrong under the settled semantics:
///
/// * `step_no` is the **logical step**; `attempt_no` is the **retry within** it. A step
///   that fails and is retried produces two proposals on the *same* step, so
///   `UNIQUE (task_id, step_no)` cannot represent a retry -- it would refuse it.
/// * Reading a legacy row's `attempt_no` as its step number invents a multi-step history
///   that never happened. Every task before composition existed was **one** logical step,
///   however many times it was retried.
///
/// # What this does
///
/// * Drops the per-step unique index and replaces it with a plain lookup index over
///   `(task_id, step_no, attempt_no)`. No new uniqueness is introduced: the
///   proposal-per-attempt rule stays where it already lives, in the daemon's state guard.
/// * Renumbers every historical proposal and approval to logical step 1.
/// * Sets `max_steps = 1` for every legacy task and `steps_completed = 1` only where the
///   task is `Completed`.
///
/// `task_step_results` keeps `PRIMARY KEY (task_id, step_no)`: one durable final result
/// per logical step, with failed and retried attempts represented by the existing attempt
/// and audit records rather than by extra rows.
///
/// A forward migration rather than an edit to stage 2, because a database that already
/// applied stage 2 holds the bad index and the attempt-derived numbering, and editing the
/// old version would leave both in place while claiming they were never created.
///
/// Nothing is deleted: only `step_no`, `max_steps` and `steps_completed` are rewritten,
/// and `attempt_no` -- the record of what actually happened -- is not touched.
pub(crate) const MIGRATION_COMPOSITION_CORRECTION: &str = r#"
DROP INDEX IF EXISTS idx_task_proposals_step;

CREATE INDEX IF NOT EXISTS idx_task_proposals_step_attempt
    ON task_proposals (task_id, step_no, attempt_no);

UPDATE task_proposals SET step_no = 1;
UPDATE task_approvals  SET step_no = 1;
UPDATE tasks SET max_steps = 1;
UPDATE tasks SET steps_completed = CASE WHEN state = 'completed' THEN 1 ELSE 0 END;
"#;

/// The SQL itself.
pub(crate) const MIGRATION_COMPOSITION: &str = r#"
ALTER TABLE tasks ADD COLUMN max_steps       INTEGER NOT NULL DEFAULT 1;
ALTER TABLE tasks ADD COLUMN steps_completed INTEGER NOT NULL DEFAULT 0;

UPDATE tasks SET max_steps = MAX(attempts, 1);
UPDATE tasks SET steps_completed = CASE WHEN state = 'completed' THEN MAX(attempts, 1) ELSE 0 END;

ALTER TABLE task_proposals ADD COLUMN step_no INTEGER NOT NULL DEFAULT 1;
UPDATE task_proposals SET step_no = attempt_no;

ALTER TABLE task_approvals ADD COLUMN step_no INTEGER NOT NULL DEFAULT 1;
UPDATE task_approvals SET step_no = attempt_no;

CREATE UNIQUE INDEX IF NOT EXISTS idx_task_proposals_step
    ON task_proposals (task_id, step_no);

-- The recorded outcome of one step.
--
-- Deliberately free of execution semantics: no lease, no worker, no approval, no digest.
-- Those are owned by `task_proposals`, `task_approvals` and the governed dispatcher, and a
-- second copy of any of them here would be a second thing to keep in step. This table
-- records what happened and what was produced; it authorises nothing.
--
-- `verification` is free text rather than a closed vocabulary, because the verifier's own
-- verdict string is the authoritative rendering and inventing a second one here would
-- create a vocabulary that stage 3 has to keep in step with `ExecutionOutcome`. A
-- `status` vocabulary is closed, because the step lifecycle is this table's own business.
CREATE TABLE IF NOT EXISTS task_step_results (
    task_id           TEXT    NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    step_no           INTEGER NOT NULL,
    status            TEXT    NOT NULL,
    verification      TEXT,
    structured_output TEXT,
    artifacts         TEXT,
    recorded_at_ms    INTEGER NOT NULL,
    PRIMARY KEY (task_id, step_no),
    CHECK (step_no >= 1),
    CHECK (status IN ('verified', 'refuted', 'undetermined', 'failed'))
);
"#;

/// Migration 9: `task_attempts` is keyed per logical step.
///
/// `attempts` counts attempts **within the current logical step**, so step 2's first
/// execution is attempt 1 of step 2. Under `PRIMARY KEY (task_id, attempt_no)` every step
/// after the first collided with step 1 on the same `attempt_no`, which made the settled
/// counter meaning unrepresentable rather than merely untidy.
///
/// A forward migration rather than an edit to an earlier version, because a database that
/// already applied version 1 holds the old key and rewriting that version's `CREATE TABLE`
/// would leave existing databases with the old shape while claiming they never had it.
///
/// The table is rebuilt rather than altered: SQLite cannot drop or narrow a primary key, so
/// the only way to widen one is to create the new table, copy, drop the old and rename. The
/// row order below matters -- copy before drop.
///
/// Backfill is `step_no = 1` for every existing row, which is the same legacy mapping
/// migration 8 applies to `tasks` and `task_proposals`: an attempt recorded before
/// composition existed was a retry of step 1, not a step of its own. Nothing is deleted and
/// `attempt_no` is not rewritten.
pub(crate) const MIGRATION_ATTEMPT_STEP_SCOPE: &str = r#"
CREATE TABLE task_attempts_scoped (
    task_id       TEXT    NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    step_no       INTEGER NOT NULL DEFAULT 1,
    attempt_no    INTEGER NOT NULL,
    worker        TEXT    NOT NULL,
    started_at_ms INTEGER NOT NULL,
    finished_at_ms INTEGER,
    outcome       TEXT,
    error         TEXT,
    actor_label   TEXT,
    PRIMARY KEY (task_id, step_no, attempt_no),
    CHECK (step_no >= 1)
);

INSERT INTO task_attempts_scoped
    (task_id, step_no, attempt_no, worker, started_at_ms, finished_at_ms, outcome, error,
     actor_label)
SELECT task_id, 1, attempt_no, worker, started_at_ms, finished_at_ms, outcome, error,
       actor_label
  FROM task_attempts;

DROP TABLE task_attempts;

ALTER TABLE task_attempts_scoped RENAME TO task_attempts;
"#;

/// The correction `MIGRATION_ATTEMPT_STEP_SCOPE` owed `task_approvals`.
///
/// # What stage 2 and the composition correction missed
///
/// Both fixed `attempt_no` used as a step identity, but only `task_attempts` and
/// `task_proposals` were given a `(task_id, step_no, attempt_no)` key. `task_approvals`
/// kept `PRIMARY KEY (task_id, attempt_no)` from stage 2.
///
/// That is wrong under the settled semantics, because **`attempt_no` restarts at 1 for
/// every logical step**: `complete_verified_step` resets `attempts` to 0 when a task
/// parks at a boundary, so the first attempt of step 2 is attempt 1 just as the first
/// attempt of step 1 was. Two logical steps of one task therefore collide on
/// `(task_id, 1)`.
///
/// The collision is silent rather than loud, which is what makes it worth a migration
/// rather than a code guard: the collision constraint was silently discarded at the
/// insert, so step 2's approval was dropped and `approval_for` handed back step 1's
/// row. A multi-step task
/// could then never have its second step approved, and the only symptom was an
/// `approval-step-mismatch` refusal naming a mismatch the caller had not caused.
///
/// Discovered by making continuation reachable rather than by inspection: before
/// `task/continue` existed no task ever reached a second logical step, so the key was
/// unreachable and untested.
///
/// # What this does
///
/// The same table rebuild [`MIGRATION_ATTEMPT_STEP_SCOPE`] applies to `task_attempts`:
/// create the corrected table, copy every row across unchanged, drop the old one, rename.
/// Copying verbatim rather than renumbering is the point — every historical approval was
/// recorded on a single logical step, so its `step_no` is already right, and inventing
/// numbers here would fabricate a multi-step history that did not happen.
///
/// A forward migration rather than an edit to stage 2, for the reason the composition
/// correction gives: a database that already applied stage 2 holds the old primary key,
/// and editing the old version would leave it in place while claiming it never existed.
pub(crate) const MIGRATION_APPROVAL_STEP_SCOPE: &str = r#"
CREATE TABLE task_approvals_scoped (
    task_id        TEXT    NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    step_no        INTEGER NOT NULL DEFAULT 1,
    attempt_no     INTEGER NOT NULL,
    digest         BLOB    NOT NULL,
    capability     TEXT    NOT NULL,
    target         TEXT,
    params         TEXT    NOT NULL,
    issued_at_ms   INTEGER NOT NULL,
    expires_at_ms  INTEGER NOT NULL,
    consumed_at_ms INTEGER,
    PRIMARY KEY (task_id, step_no, attempt_no),
    CHECK (step_no >= 1)
);

INSERT INTO task_approvals_scoped
    (task_id, step_no, attempt_no, digest, capability, target, params,
     issued_at_ms, expires_at_ms, consumed_at_ms)
SELECT task_id, step_no, attempt_no, digest, capability, target, params,
       issued_at_ms, expires_at_ms, consumed_at_ms
  FROM task_approvals;

DROP TABLE task_approvals;

ALTER TABLE task_approvals_scoped RENAME TO task_approvals;
"#;

/// Migration 11 — the side-effect ledger records its own repeat-safety. V-93.
pub(crate) const MIGRATION_EFFECT_IDEMPOTENCY: &str = r#"
-- The repeat-safety of the *effect*, recorded when it is reserved.
--
-- V-93. `tasks.idempotent` says whether the task may be re-run as a unit; this says
-- whether *this* side effect may be repeated. They are different facts and V-92
-- already made that point deliberately, reading the capability's own declaration
-- rather than the task row. Recovery needs the same answer at a point where the
-- task row cannot supply it: a task is created before the capability that will run
-- on it is known, and the daemon's `task/create` defaults to a `query` kind, so a
-- task that goes on to run a non-idempotent capability is very often flagged
-- idempotent at the task level. Deciding recovery from that flag would leave the
-- hole open.
--
-- `NOT NULL DEFAULT 0` is the fail-closed direction: a row written before this
-- column existed, or by any writer that did not supply it, is treated as one that
-- must not be repeated. That is the correct reading of an effect whose repeat-safety
-- nobody recorded.
--
-- Added by `ALTER TABLE` rather than by recreating the table, so the existing CHECK
-- and the foreign key are untouched. The column therefore carries no CHECK of its
-- own, which is why `idempotent IN (0,1)` is enforced in `decode_effect` instead --
-- `max_steps` and `steps_completed` have the same gap.
ALTER TABLE task_effects ADD COLUMN idempotent INTEGER NOT NULL DEFAULT 0;
"#;

/// Migration 13 — the effect ledger records the logical step it belongs to.
///
/// # The defect this corrects
///
/// `recover()` decided whether a task held uncertain work by asking whether *any* of
/// its effect rows was both not `not-performed` and flagged non-idempotent. That is a
/// question about the whole task, and the answer it needs is about one execution.
///
/// The two differ, because `tasks.attempts` counts attempts **within the current logical
/// step** and is reset to `0` by `complete_verified_step` at every step boundary. So
/// step 1's first attempt and step 2's first attempt are both `attempt_no = 1`, and
/// nothing in `task_effects` distinguished them: the table had `task_id`, `attempt_no`
/// and a `step_key` that holds the *capability id*, not a step number.
///
/// The consequence is that a verified, non-idempotent effect from a **completed earlier
/// step** made the whole task unrecoverable. `filesystem/read-text` and
/// `filesystem/write-text` both deliberately leave `idempotent` false, so any
/// multi-step task that had completed a step with either of them could never be
/// recovered again once a later step crashed. `NeedsVerification` is terminal and
/// unclaimable, so that is permanent.
///
/// # Why the column is nullable rather than defaulted
///
/// `step_no INTEGER NOT NULL DEFAULT 1` would be a fabrication: it would assert that
/// every pre-existing effect belongs to step 1, which is exactly the legacy mapping
/// migrations 8 and 9 apply to `task_attempts` and `task_proposals` **only** because
/// those tables were written by a build that predated composition entirely.
///
/// The evidence here is weaker. The column that records whether an effect may be
/// repeated is `idempotent`, added in version 11; before that the ledger recorded only
/// what the dispatcher had done. So a row can exist whose step was never recorded at
/// all, and `NULL` says exactly that: *this row's step is not known*. It is a statement
/// about the absence of evidence, not an invented step number.
///
/// `recover()` reads `NULL` as "this row might belong to the execution being recovered"
/// and therefore fails safe. That is the direction that cannot duplicate an effect, and
/// it costs at most one human decision per affected task.
///
/// # Why `idempotency_key` is not parsed instead
///
/// The key already contains the step — it is built as
/// `{len}/{task}/{capability}/{step}/{attempt}`. Parsing it would avoid a migration and
/// would be worse: a security decision would then depend on a `format!` in another
/// crate, and a change to that format would silently change what recovery considers
/// uncertain. The column is relational for the same reason `task_approvals` and
/// `task_proposals` carry `step_no` as a column rather than inside a key.
///
/// # Why `ALTER TABLE` and not a rebuild
///
/// The column is nullable, so it needs no default, and SQLite's `ALTER TABLE ADD COLUMN`
/// accepts a `CHECK` when every existing row satisfies it — which `NULL` does, via
/// `step_no IS NULL`. Migrations 9, 10 and 12 had to rebuild their tables because they
/// were changing a primary key or adding a `CHECK` that `ADD COLUMN` cannot express; this
/// one can be expressed, so rebuilding would be churn.
pub(crate) const MIGRATION_EFFECT_STEP_SCOPE: &str = r#"
ALTER TABLE task_effects
    ADD COLUMN step_no INTEGER CHECK (step_no IS NULL OR step_no >= 1);

-- The identity recovery actually queries: one task, one step, one attempt. The existing
-- `(task_id, attempt_no)` index cannot serve it, because `attempt_no` alone does not
-- identify an attempt without the step.
CREATE INDEX IF NOT EXISTS idx_task_effects_scope
    ON task_effects (task_id, step_no, attempt_no);
"#;

/// Migration 12 — the approval digest's length is enforced by the database. V-94.
///
/// Recreates `task_approvals` rather than using `ALTER TABLE`, because SQLite cannot add
/// a CHECK to an existing table. That is the same trade migration 10 already made, and
/// it is the right one here: the digest is the binding between an approval and the
/// operation it authorises, and a durable layer that will store a blob of any length
/// under that column has no invariant left to lose.
///
/// The CHECK is `length(digest) = 32` and not `length(digest) BETWEEN 1 AND 32`, because
/// an empty digest is exactly the value the previous parser manufactured from
/// unparseable input. A range check would have accepted it.
///
/// The other columns, their types, the primary key and the foreign key are carried over
/// verbatim, so nothing else about the table changes.
///
/// # Every column is copied, including `consumed_at_ms`
///
/// The copy below selects `consumed_at_ms` rather than a literal `NULL`, and that is the
/// whole content of one claim this migration used to make in the other direction: that
/// *"a row can only reach here having never been consumed, because a consumed row cannot
/// be re-inserted under this primary key."* Both halves are wrong. The row **is**
/// re-inserted — that is what the `INSERT ... SELECT` does — under a primary key
/// identical to the one it came from, so nothing about the copy refuses a consumed row.
///
/// The consequence was not cosmetic. `record_approval_replacing_expired` decides whether
/// an approval may be replaced by consulting `consumed_at_ms.is_some()`, and it says
/// explicitly that it checks `steps_completed` too so the decision "does not rest on a
/// single write that some future path might skip". Writing `NULL` removed one of the two.
/// A database that had executed even one approved attempt — the normal case, since
/// `begin_execution_spending_approval` is what takes the execution lease — came out of
/// this migration with its consumption records erased and its approvals looking unspent.
///
/// # What the digest filter actually rejects
///
/// `WHERE typeof(digest) = 'blob' AND length(digest) = 32`, and both halves are
/// load-bearing. `length()` alone is not a type check: SQLite is dynamically typed, so a
/// 32-character **TEXT** value satisfies `length(digest) = 32` and would have been
/// carried into the new table as a digest. A 32-character string containing no hex digit
/// at all is not an authority digest and must not become one, so the filter names the
/// storage class the CHECK is about.
///
/// Discarding such a row is still correct, for the same reason it was correct before:
/// `digest BLOB NOT NULL` under a `length(digest) = 32` CHECK is the binding between an
/// approval and the operation it authorises, and a row that cannot satisfy it was never
/// authority. The `CHECK` itself cannot be tightened to `typeof(digest) = 'blob'` without
/// also changing the value written by `record_approval`, so the type requirement lives in
/// the copy's `WHERE` and in `parse_approval_digest`, which refuses a non-hex value with
/// a typed error rather than a slice.
pub(crate) const MIGRATION_APPROVAL_DIGEST_LENGTH: &str = r#"
CREATE TABLE task_approvals_length_checked (
    task_id        TEXT    NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    step_no        INTEGER NOT NULL DEFAULT 1,
    attempt_no     INTEGER NOT NULL,
    digest         BLOB    NOT NULL,
    capability     TEXT    NOT NULL,
    target         TEXT,
    params         TEXT    NOT NULL,
    issued_at_ms   INTEGER NOT NULL,
    expires_at_ms  INTEGER NOT NULL,
    consumed_at_ms INTEGER,
    PRIMARY KEY (task_id, step_no, attempt_no),
    CHECK (step_no >= 1),
    -- The authority digest is exactly 32 bytes, always. V-94.
    CHECK (length(digest) = 32)
);

INSERT INTO task_approvals_length_checked
    (task_id, step_no, attempt_no, digest, capability, target, params,
     issued_at_ms, expires_at_ms, consumed_at_ms)
SELECT task_id, step_no, attempt_no, digest, capability, target, params,
       issued_at_ms, expires_at_ms, consumed_at_ms
  FROM task_approvals
 WHERE typeof(digest) = 'blob'
   AND length(digest) = 32;

DROP TABLE task_approvals;

ALTER TABLE task_approvals_length_checked RENAME TO task_approvals;
"#;

/// Migration 14 — one proposal per execution identity. V-97.
///
/// # What is being enforced
///
/// `(task_id, step_no, attempt_no)` is the identity a proposal occupies. `task_attempts`
/// (migration 9) and `task_approvals` (migration 10) both already carry exactly this as
/// their `PRIMARY KEY`. `task_proposals` carried only `proposal_id`, a surrogate minted as
/// `p-{task_id}-{milliseconds}`, so the invariant was enforced nowhere: a second proposal
/// for one identity coexisted with the first, and `record_approval` -- which is keyed on
/// the identity, not on `proposal_id` -- could not tell which proposal its row belonged
/// to.
///
/// `proposal_id` stays the primary key. It is the row's own name, every caller addresses a
/// proposal by it (`proposal_by_id`, `decide_proposal`, `begin_execution_spending_approval`),
/// and replacing it would be a larger change than the defect. The identity gets its own
/// unique index beside it.
///
/// # Why migration 8's index was not enough
///
/// Migration 7 created `UNIQUE (task_id, step_no)`. Migration 8 dropped it, and that
/// reasoning was correct: a retried step produces two proposals on the *same* step, so a
/// per-step uniqueness cannot represent a retry. The replacement was a plain lookup index
/// over the triple, and the conclusion drawn from it -- that "no new uniqueness is
/// introduced" -- is where the design went wrong. The triple was the key that was wanted.
///
/// # Existing duplicates are classified, never assumed absent
///
/// They are reachable, so this migration does not begin by creating the index and hoping.
/// It first asks whether any identity holds **more than one distinct action**.
///
/// * **Distinguishable only by `proposal_id`** -- same `capability`, same `target`, same
///   `params`. Two requests for the same action; one of them is redundant. Reconciled
///   deterministically (earliest `created_at_ms`, then lowest `proposal_id`, a total order
///   so every host picks the same survivor), and the discarded rows are written to
///   `task_events` first. Not silent: the trail is where an operator finds out.
/// * **Two different actions** -- same identity, different `capability`, `target` or
///   `params`. Choosing one is an *authority* decision, and a schema migration has no
///   business making it: the two rows disagree about what was going to happen, and both
///   may have been approved. This migration **refuses to run** instead, with a message
///   naming the offending identities, and the runner rolls it back. An operator resolves
///   the ambiguity and re-runs.
///
/// # Ordering
///
/// The guard runs *before* the delete and *before* the index, so a database that cannot be
/// reconciled is left exactly as it was.
pub(crate) const MIGRATION_PROPOSAL_IDENTITY: &str = r#"
-- Step 1: refuse to proceed if any execution identity holds two DIFFERENT actions.
--
-- A temp table rather than a permanent one: this is migration scratch, and it must not
-- outlive the statement. `RAISE(ABORT, ...)` is only legal inside a trigger, which is what
-- makes this an abort *with a reason* rather than a bare CHECK failure an operator has to
-- interpret.
CREATE TEMP TABLE v97_proposal_conflict_guard (
    conflicting_identities INTEGER NOT NULL
);

CREATE TEMP TRIGGER v97_abort_on_conflicting_proposals
AFTER INSERT ON v97_proposal_conflict_guard
WHEN NEW.conflicting_identities > 0
BEGIN
    SELECT RAISE(ABORT, 'task_proposals holds two different actions for one (task_id, step_no, attempt_no); \
resolve them by hand before migrating, because choosing between them is an authority decision');
END;

INSERT INTO v97_proposal_conflict_guard (conflicting_identities)
SELECT COUNT(*)
  FROM (SELECT task_id, step_no, attempt_no
          FROM task_proposals
         GROUP BY task_id, step_no, attempt_no
        HAVING COUNT(*) > 1
           AND COUNT(DISTINCT capability
                     || char(31) || COALESCE(target, char(30))
                     || char(31) || params) > 1) AS conflicting;

-- Step 2: record every redundant row in the audit trail BEFORE deleting it.
--
-- `task_events` is append-only and the only durable place this can be written, and
-- recording it first means a crash between the two statements leaves a row that is
-- both still present and already documented -- the recoverable direction. The detail
-- names the survivor, so the trail says which of the two won and why it was not
-- arbitrary.
INSERT INTO task_events (task_id, at_ms, kind, from_state, to_state, worker, attempt_no, detail)
SELECT p.task_id, 0, 'proposal-identity-reconciled', NULL, NULL, p.proposer, p.attempt_no,
       'redundant proposal ' || p.proposal_id || ' duplicates '
       || (SELECT k.proposal_id
             FROM task_proposals k
            WHERE k.task_id = p.task_id AND k.step_no = p.step_no AND k.attempt_no = p.attempt_no
            ORDER BY k.created_at_ms ASC, k.proposal_id ASC
            LIMIT 1)
       || ' on the same execution identity'
  FROM task_proposals p
 WHERE EXISTS (SELECT 1
                 FROM task_proposals k
                WHERE k.task_id = p.task_id AND k.step_no = p.step_no
                  AND k.attempt_no = p.attempt_no)
   AND p.proposal_id <> (SELECT k.proposal_id
                           FROM task_proposals k
                          WHERE k.task_id = p.task_id AND k.step_no = p.step_no
                            AND k.attempt_no = p.attempt_no
                          ORDER BY k.created_at_ms ASC, k.proposal_id ASC
                          LIMIT 1);

-- Step 3: delete exactly the rows step 2 documented.
DELETE FROM task_proposals
 WHERE EXISTS (SELECT 1
                 FROM task_proposals k
                WHERE k.task_id = task_proposals.task_id
                  AND k.step_no = task_proposals.step_no
                  AND k.attempt_no = task_proposals.attempt_no)
   AND proposal_id <> (SELECT k.proposal_id
                         FROM task_proposals k
                        WHERE k.task_id = task_proposals.task_id
                          AND k.step_no = task_proposals.step_no
                          AND k.attempt_no = task_proposals.attempt_no
                        ORDER BY k.created_at_ms ASC, k.proposal_id ASC
                        LIMIT 1);

-- Step 4: the constraint, and the lookup index that migration 8 left behind.
--
-- `idx_task_proposals_step_attempt` has exactly these three columns, so it is dropped and
-- recreated as unique rather than adding a second index over the same columns. The name is
-- kept, so nothing that references it breaks, and the planner still gets one index.
DROP INDEX IF EXISTS idx_task_proposals_step_attempt;

CREATE UNIQUE INDEX idx_task_proposals_step_attempt
    ON task_proposals (task_id, step_no, attempt_no);
"#;

/// Adds the durable per-claim generation used to fence stale same-worker writes.
///
/// `attempts` cannot serve this purpose: it is deliberately reset at a verified step
/// boundary, so the first claim of two different logical steps would otherwise share a
/// value. Existing rows begin at zero and the first successful claim increments the value
/// atomically with the lease grant.
pub(crate) const MIGRATION_CLAIM_GENERATION: &str = r#"
ALTER TABLE tasks ADD COLUMN claim_generation INTEGER NOT NULL DEFAULT 0;
"#;

/// Records the execution-authorization context on each attempt.
///
/// `task_attempts` already identified `(task_id, step_no, attempt_no)`, but it did not
/// say which claim generation actually authorized the dispatch, which proposal (if any)
/// was executed, or where the authority came from. The task row's current generation is
/// mutable and is advanced by later claims, so it cannot reconstruct older attempts.
///
/// All three columns are nullable: a historical attempt has no reliable value for them,
/// and writing a guessed generation or proposal would assert evidence that does not exist.
/// New attempts populate all three at creation, before dispatch becomes possible.
pub(crate) const MIGRATION_ATTEMPT_EXECUTION_CONTEXT: &str = r#"
ALTER TABLE task_attempts ADD COLUMN claim_generation INTEGER;
ALTER TABLE task_attempts ADD COLUMN proposal_id TEXT;
ALTER TABLE task_attempts ADD COLUMN authorization_source TEXT
    CHECK (authorization_source IS NULL
           OR authorization_source IN ('task-claim', 'approved-proposal'));
"#;

/// Binds an approval to the exact proposal it authorises.
///
/// Nullable because historical approvals have no reliable proposal association; a
/// guessed id would assert evidence that does not exist. New proposal-backed approvals
/// persist the id and carry a v4 digest that binds it, so two same-content proposals
/// cannot share one approval.
pub(crate) const MIGRATION_APPROVAL_PROPOSAL_BINDING: &str = r#"
ALTER TABLE task_approvals ADD COLUMN proposal_id TEXT;
"#;

/// Durable accepted-plan obligations and effect adjudications (Package 5).
///
/// Obligations are created once, from the accepted task's own step bound, at task
/// acceptance (enqueue in this build). Historical tasks have no rows and remain
/// indeterminate; nothing is backfilled as a verified obligation. Adjudications are
/// append-only and always name one exact effect-record identity.
pub(crate) const MIGRATION_PLAN_OBLIGATIONS_AND_ADJUDICATIONS: &str = r#"
CREATE TABLE IF NOT EXISTS task_plan_obligations (
    task_id        TEXT    NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    step_no        INTEGER NOT NULL,
    accepted_at_ms INTEGER NOT NULL,
    PRIMARY KEY (task_id, step_no),
    CHECK (step_no >= 1)
);

CREATE TABLE IF NOT EXISTS effect_adjudications (
    seq             INTEGER PRIMARY KEY AUTOINCREMENT,
    effect_key      TEXT    NOT NULL,
    task_id         TEXT    NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    step_no         INTEGER,
    attempt_no      INTEGER NOT NULL,
    outcome         TEXT    NOT NULL,
    rationale       TEXT    NOT NULL,
    operator        TEXT    NOT NULL,
    evidence_refs   TEXT    NOT NULL,
    recorded_at_ms  INTEGER NOT NULL,
    audit_seq       INTEGER,
    CHECK (outcome IN ('observed','not-performed','unknown')),
    CHECK (length(rationale) > 0),
    CHECK (length(operator) > 0)
);

CREATE INDEX IF NOT EXISTS idx_effect_adjudications_effect
    ON effect_adjudications (effect_key, seq);
"#;

/// Ordinary application code must never rewrite or remove audit history.
///
/// The chain detects corruption after the fact, but prevention at the persistence
/// boundary is stronger. These triggers do not block INSERT, migrations that create
/// the table, or a privileged operator who can drop triggers and edit the file; they
/// prevent a normal repository call from changing an existing record.
pub(crate) const MIGRATION_AUDIT_APPEND_ONLY: &str = r#"
CREATE TRIGGER IF NOT EXISTS audit_log_no_update
BEFORE UPDATE ON audit_log
BEGIN
    SELECT RAISE(ABORT, 'audit_log is append-only');
END;

CREATE TRIGGER IF NOT EXISTS audit_log_no_delete
BEFORE DELETE ON audit_log
BEGIN
    SELECT RAISE(ABORT, 'audit_log is append-only');
END;
"#;

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::Connection;

    /// Applies the Phase 2 SQL to a fresh connection.
    fn migrated() -> Connection {
        let c = Connection::open_in_memory().expect("open");
        for (_, sql) in MIGRATION_SQL {
            c.execute_batch(sql).expect("apply");
        }
        c
    }

    /// Tables we created, excluding SQLite's own `sqlite_%` bookkeeping.
    ///
    /// `sqlite_sequence` appears because `task_events` uses AUTOINCREMENT, and
    /// that is deliberate: it is what makes log sequence numbers monotonic and
    /// never reused. It is SQLite's table, not ours.
    fn table_names(conn: &Connection) -> Vec<String> {
        let mut stmt = conn
            .prepare(
                "SELECT name FROM sqlite_master WHERE type='table'
                   AND name NOT LIKE 'sqlite_%' ORDER BY name;",
            )
            .expect("prepare");
        stmt.query_map([], |r| r.get::<_, String>(0))
            .expect("query")
            .filter_map(Result::ok)
            .collect()
    }

    #[test]
    fn phase_two_creates_exactly_the_declared_tables() {
        // Named explicitly so a table added "just in case" fails this test.
        // `schema_meta` is added by the migration runner and so is absent here.
        let names = table_names(&migrated());
        // Every name here is required by a decision already written down, and this
        // test is what makes adding one a deliberate act rather than a side effect.
        // `audit_log` and `spent_approvals` are the durable security state:
        // ADR-0027's control S33 ("for every action the record answers five
        // questions") and TP-6's single-use, which were previously both
        // process-local and therefore only true for one process lifetime.
        let mut expected = vec![
            "audit_log",
            "schedule_fires",
            "schedules",
            "spent_approvals",
            "task_approvals",
            "task_attempts",
            "task_proposals",
            "task_effects",
            "task_events",
            "tasks",
        ];
        expected.sort_unstable();
        assert_eq!(names, expected, "unexpected tables");
    }

    #[test]
    fn the_sql_is_idempotent() {
        // Re-running every migration must be a no-op, because ADR-0017 requires
        // migrations to be idempotent and a retry after a crash is routine.
        let c = migrated();
        for (_, sql) in MIGRATION_SQL {
            c.execute_batch(sql).expect("re-apply");
        }
        assert_eq!(table_names(&c).len(), 10);
    }

    #[test]
    fn a_leased_task_is_insertable_and_an_unknown_state_is_not() {
        let c = migrated();
        let ok = "INSERT INTO tasks (id, kind, state, idempotent, max_attempts,
                       lease_holder, lease_expires_at_ms, created_at_ms, updated_at_ms)
                   VALUES ('t', 'workflow', 'running', 0, 3, 'w1', 999, 0, 0)";
        c.execute(ok, []).expect("a valid leased row must insert");
        let bad = "INSERT INTO tasks (id, kind, state, idempotent, max_attempts,
                       created_at_ms, updated_at_ms)
                   VALUES ('u', 'workflow', 'thinking', 0, 3, 0, 0)";
        assert!(
            c.execute(bad, []).is_err(),
            "an unknown state must be refused by the CHECK"
        );
    }

    #[test]
    fn a_lease_holder_without_an_expiry_is_refused() {
        // The exact shape that would make fencing impossible (ADR-0032's finding).
        let c = migrated();
        let sql = "INSERT INTO tasks (id, kind, state, idempotent, max_attempts,
                          lease_holder, created_at_ms, updated_at_ms)
                   VALUES ('t', 'workflow', 'running', 0, 3, 'w1', 0, 0)";
        let err = c
            .execute(sql, [])
            .expect_err("half a lease must be refused");
        assert!(
            err.to_string().contains("lease_holder"),
            "the named constraint should identify the lease pair: {err}"
        );
    }

    #[test]
    fn a_dead_lettered_task_must_carry_its_timestamp_and_vice_versa() {
        let c = migrated();
        let missing_ts = "INSERT INTO tasks (id, kind, state, idempotent, max_attempts,
                                         created_at_ms, updated_at_ms)
                          VALUES ('a','workflow','dead-lettered',0,3,0,0)";
        assert!(
            c.execute(missing_ts, []).is_err(),
            "missing dead_lettered_at_ms"
        );
        let spurious_ts = "INSERT INTO tasks (id, kind, state, idempotent, max_attempts,
                                              dead_lettered_at_ms, created_at_ms, updated_at_ms)
                           VALUES ('b','workflow','failed',0,3,5,0,0)";
        assert!(
            c.execute(spurious_ts, []).is_err(),
            "dead_lettered_at_ms on a non-dead-lettered task"
        );
    }

    #[test]
    fn an_effect_is_pending_exactly_while_unresolved() {
        let c = migrated();
        c.execute(
            "INSERT INTO tasks (id,kind,state,idempotent,max_attempts,created_at_ms,updated_at_ms)
                   VALUES ('t','query','pending',1,3,0,0)",
            [],
        )
        .expect("task");
        let pending = "INSERT INTO task_effects
            (idempotency_key,task_id,attempt_no,step_key,status,reserved_at_ms)
            VALUES ('k','t',1,'s','pending',0)";
        c.execute(pending, [])
            .expect("a reserved effect must insert");
        let stamped = "INSERT INTO task_effects
            (idempotency_key,task_id,attempt_no,step_key,status,reserved_at_ms,resolved_at_ms)
            VALUES ('k2','t',1,'s','pending',0,99)";
        assert!(
            c.execute(stamped, []).is_err(),
            "a pending effect with a resolution time is the TP-12 hole"
        );
    }

    #[test]
    fn the_same_idempotency_key_cannot_be_reserved_twice() {
        // The dedupe guarantee, at the schema level rather than in application code.
        let c = migrated();
        c.execute(
            "INSERT INTO tasks (id,kind,state,idempotent,max_attempts,created_at_ms,updated_at_ms)
                   VALUES ('t','query','pending',1,3,0,0)",
            [],
        )
        .expect("task");
        let ins = "INSERT INTO task_effects
            (idempotency_key,task_id,attempt_no,step_key,status,reserved_at_ms)
            VALUES (?1,'t',1,'s','pending',0)";
        c.execute(ins, rusqlite::params!["same-key"])
            .expect("first reservation");
        assert!(
            c.execute(ins, rusqlite::params!["same-key"]).is_err(),
            "a duplicate idempotency key must be refused"
        );
    }

    #[test]
    fn approvals_are_scoped_to_one_attempt() {
        // The TP-6 mechanism: two attempts on one task cannot share an approval row.
        let c = migrated();
        c.execute(
            "INSERT INTO tasks (id,kind,state,idempotent,max_attempts,created_at_ms,updated_at_ms)
                   VALUES ('t','workflow','pending',0,3,0,0)",
            [],
        )
        .expect("task");
        let ins = "INSERT INTO task_approvals
            (task_id,attempt_no,digest,capability,target,params,issued_at_ms,expires_at_ms)
            VALUES ('t',?1,x'00',?2,NULL,'',0,999)";
        c.execute(ins, rusqlite::params![1i64, "cap"])
            .expect("attempt 1 approval");
        assert!(
            c.execute(ins, rusqlite::params![1i64, "cap"]).is_err(),
            "the same attempt must not carry two approvals"
        );
        assert!(
            c.execute(ins, rusqlite::params![2i64, "cap"]).is_ok(),
            "a new attempt is a new row, which is why it cannot inherit the old one"
        );
    }

    #[test]
    fn a_fire_is_identifiable_only_by_its_schedule_and_time() {
        // TP-8's exactly-once key.
        let c = migrated();
        c.execute(
            "INSERT INTO schedules (id,cron,timezone,misfire_policy,catch_up_cap,enabled,
                                           authorised_by,created_at_ms,updated_at_ms)
                   VALUES ('s','0 * * * *','UTC','fire-all',10,1,'u',0,0)",
            [],
        )
        .expect("schedule");
        let ins = "INSERT INTO schedule_fires (schedule_id,fire_time_ms,catch_up,created_at_ms)
                   VALUES ('s',?1,0,0)";
        c.execute(ins, rusqlite::params![1000i64])
            .expect("first fire");
        assert!(
            c.execute(ins, rusqlite::params![1000i64]).is_err(),
            "duplicate fire"
        );
        assert!(
            c.execute(ins, rusqlite::params![2000i64]).is_ok(),
            "a different instant is fine"
        );
    }

    #[test]
    fn the_misfire_threshold_is_present_exactly_when_the_policy_needs_one() {
        let c = migrated();
        let base = "INSERT INTO schedules (id,cron,timezone,misfire_policy,misfire_minutes,
                                            catch_up_cap,enabled,authorised_by,created_at_ms,updated_at_ms)
                    VALUES (?1,'0 * * * *','UTC',?2,?3,10,1,'u',0,0)";
        c.execute(
            base,
            rusqlite::params!["a", "fire-all", Option::<i64>::None],
        )
        .expect("no threshold");
        assert!(
            c.execute(base, rusqlite::params!["b", "fire-all", Some(60i64)])
                .is_err(),
            "a threshold on a policy that ignores it"
        );
        assert!(
            c.execute(
                base,
                rusqlite::params!["c", "skip-if-older", Option::<i64>::None]
            )
            .is_err(),
            "a threshold is required by skip-if-older"
        );
        c.execute(base, rusqlite::params!["d", "skip-if-older", Some(60i64)])
            .expect("both present");
    }

    #[test]
    fn the_state_list_is_the_domain_state_list() {
        // Derived from the domain, not hand-written. A `CHECK` constraint that
        // omits a state would make that state unstorable, and one that names a
        // state the domain does not have would accept a row no state machine
        // recognises. Both are silent, so the two lists are compared here.
        //
        // The TP-7 power-loss verifier has its *own* vocabulary, and it is checked
        // against this list from `orxnud-task` -- which is the only crate allowed to
        // see both (store may not depend on task; see gate G2).
        let from_domain: Vec<&str> = orxnud_domain::task_state::TaskState::ALL
            .iter()
            .map(|s| s.as_wire_str())
            .collect();
        assert_eq!(TASK_STATES, from_domain.as_slice());
    }

    #[test]
    fn the_misfire_and_effect_vocabularies_are_the_domains() {
        // Same reasoning as the state list: one source of truth per vocabulary.
        let policies: Vec<&str> = [
            orxnud_domain::task_state::MisfirePolicy::FireAll,
            orxnud_domain::task_state::MisfirePolicy::FireOnce,
            orxnud_domain::task_state::MisfirePolicy::FireNextOnly,
            orxnud_domain::task_state::MisfirePolicy::Pause,
        ]
        .iter()
        .map(|p| p.as_wire_str())
        .collect();
        for p in &policies {
            assert!(
                MISFIRE_POLICIES.contains(p),
                "{p} is missing from the CHECK list"
            );
        }
        assert!(
            MISFIRE_POLICIES.contains(
                &orxnud_domain::task_state::MisfirePolicy::SkipIfOlderMinutes(0).as_wire_str()
            ),
            "skip-if-older is missing from the CHECK list"
        );
        assert_eq!(EFFECT_STATUSES.len(), 4);
        assert!(
            EFFECT_STATUSES.contains(&"unknown"),
            "TP-12 needs an `unknown` status"
        );
    }

    #[test]
    fn every_migration_sql_block_is_non_empty() {
        for (name, sql) in MIGRATION_SQL {
            assert!(!sql.trim().is_empty(), "{name} is empty");
            assert!(sql.contains("CREATE TABLE"), "{name} creates no table");
        }
    }

    #[test]
    fn no_migration_mentions_a_credential() {
        // ADR-0028 invariant 4: credentials are never state. A schema that grew a
        // secret column would be a serious breach, so the SQL is checked for it.
        let suspicious = [
            "password",
            "secret_value",
            "api_key",
            "token_value",
            "credential",
        ];
        for (name, sql) in MIGRATION_SQL {
            let lower = sql.to_lowercase();
            for needle in suspicious {
                assert!(
                    !lower.contains(needle),
                    "{name} mentions {needle:?}; ADR-0028 invariant 4 forbids it"
                );
            }
        }
    }
}
