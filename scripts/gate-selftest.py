#!/usr/bin/env python3
"""Self-tests for the G2d and G3 boundary gates.

# Why this drives the real gate

A self-test of a *copy* of the gate's logic proves only that the copy agrees with
itself. If the copy and the gate disagree, the copy is the thing that was tested. So
every case here builds a temporary fixture tree and runs the real
``scripts/ci-gates.sh G2d|G3`` over it, with ``ORXNUD_GATE_ROOT`` pointing at the
fixture. A case passes only when the actual gate accepts or rejects it.

The exit status is what CI reads. Nothing in this file is a stand-in.

# The three kinds of case

* **must fail** -- a fixture containing a real boundary crossing. If the gate passes it,
  the gate is broken.
* **must pass** -- legitimate code that must keep working. A gate that rejects these has
  become a gate people disable, which is how the original bypasses existed.
* **adversarial** -- semantically equivalent spellings of the same construct, which must
  all reach the same verdict. This is the class a regular expression gets wrong.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GATE = os.path.join(REPO, "scripts", "ci-gates.sh")
COVERAGE = os.path.join(REPO, "scripts", "test-coverage.py")

# Minimal but *faithful* copies of the two crates G2d now reads.
#
# Authority lives in orxnud-policy, beside the `pub(crate)` constructors that mint it,
# and the sealed capability traits live in orxnud-capability. A fixture whose shapes
# differed from the real ones would be testing a different invariant -- which is how a
# gate passes while meaning something else.
POLICY_SRC = """\
pub struct AuthorisationProof {
    policy_version: String,
}

impl AuthorisationProof {
    pub(crate) fn issue(policy_version: impl Into<String>) -> Self {
        Self { policy_version: policy_version.into() }
    }
    pub fn policy_version(&self) -> &str {
        &self.policy_version
    }
}

pub struct CapabilityInvocation {
    step: u32,
}

impl CapabilityInvocation {
    pub(crate) fn authorise(_request: &(), step: u32) -> Self {
        Self { step }
    }
    pub fn step(&self) -> u32 {
        self.step
    }
}

pub struct DispatchView<'a> {
    step: u32,
    _p: &'a u32,
}
"""

CAPABILITY_SRC = """\
use orxnud_policy::CapabilityInvocation;

pub(crate) trait CapabilityAdapter {
    fn invoke(&self, view: &u32) -> Result<(), String>;
}

pub(crate) trait AdapterBundle {
    fn adapter(&self) -> &dyn CapabilityAdapter;
}

// Naming an authority type is legitimate: a capability crate receives an invocation
// and cannot construct one. The fixture needs one, or the must-pass cases would not
// show that the gate tells "names" apart from "mints".
pub fn execute(invocation: &CapabilityInvocation) -> u32 {
    invocation.step()
}
"""

# orxnud-domain must re-export nothing: everything depends on it, so a re-export there
# would put the minting constructor in reach of the whole workspace.
DOMAIN_SRC = """\
pub struct ActionRequest {
    pub step: u32,
}

impl ActionRequest {
    pub fn new(step: u32) -> Self {
        Self { step }
    }
}
"""


class Fixture:
    """A temporary repository-shaped tree the real gate can be pointed at."""

    def __init__(self, root: str) -> None:
        self.root = root
        for crate in ("orxnud-domain", "orxnud-policy", "orxnud-capability", "orxnud-task"):
            os.makedirs(os.path.join(root, "crates", crate, "src"), exist_ok=True)
        self.write("crates/orxnud-domain/src/lib.rs", DOMAIN_SRC)
        self.write("crates/orxnud-policy/src/authority.rs", POLICY_SRC)
        self.write("crates/orxnud-capability/src/dispatch.rs", CAPABILITY_SRC)
        self.write("crates/orxnud-task/src/lib.rs", "")

    def write(self, rel: str, text: str) -> None:
        path = os.path.join(self.root, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)

    def gate(self, which: str) -> subprocess.CompletedProcess[str]:
        env = dict(os.environ, ORXNUD_GATE_ROOT=self.root)
        return subprocess.run(
            ["bash", GATE, which],
            capture_output=True,
            text=True,
            env=env,
            cwd=REPO,
            check=False,
        )


class DocFixture:
    """A temporary cargo workspace the real G15 can be pointed at.

    G15 runs `cargo doc`, so unlike the boundary gates it cannot be driven by a
    source transform over this repository's own crates: the fixture has to be a real
    workspace, because the behaviour under test is rustdoc's, not a text substitution's.
    """

    def __init__(self, root: str, lib: str) -> None:
        self.root = root
        crate = os.path.join(root, "crates", "docfix")
        os.makedirs(os.path.join(crate, "src"), exist_ok=True)
        self.write("Cargo.toml", DOC_WORKSPACE)
        self.write("crates/docfix/Cargo.toml", DOC_CRATE)
        self.write("crates/docfix/src/lib.rs", lib)

    def write(self, rel: str, text: str) -> None:
        path = os.path.join(self.root, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)

    def gate(self) -> subprocess.CompletedProcess[str]:
        env = dict(os.environ, ORXNUD_DOC_ROOT=self.root)
        # A target directory of its own, so the fixture cannot write into this
        # repository's target/ and cannot inherit a warm cache that hides a warning.
        env["CARGO_TARGET_DIR"] = os.path.join(self.root, "target")
        return subprocess.run(
            ["bash", GATE, "G15"],
            capture_output=True,
            text=True,
            env=env,
            cwd=REPO,
            check=False,
        )


DOC_WORKSPACE = """[workspace]
members = ["crates/docfix"]
resolver = "2"
"""

DOC_CRATE = """[package]
name = "docfix"
version = "0.0.0"
edition = "2021"
publish = false
"""

# Positive: public documentation that links only to public items.
DOC_CLEAN = """//! A crate whose documentation resolves.
//!
//! The public method is [`Thing::visible`].

/// The public surface.
pub struct Thing;

impl Thing {
    /// A public method, linked correctly above.
    pub fn visible(&self) -> u8 {
        private_helper()
    }
}

fn private_helper() -> u8 {
    7
}
"""

# Negative: public documentation linking to a private item. This is the exact class
# of defect CI run #59 reported and the local gate suite missed.
DOC_PRIVATE_LINK = """//! A crate whose documentation links to something private.
//!
//! The implementation is [`Thing::hidden`], which is crate-private, so this link
//! cannot resolve in public documentation.

/// The public surface.
pub struct Thing;

impl Thing {
    /// A public method.
    pub fn visible(&self) -> u8 {
        self.hidden()
    }

    /// Crate-private, and linked from the module documentation above.
    fn hidden(&self) -> u8 {
        7
    }
}
"""

# Negative: a link to a name that does not exist at all.
DOC_BROKEN_LINK = """//! A crate whose documentation links to a name that does not exist.
//!
//! See [`Thing::absent`] for details.

/// The public surface.
pub struct Thing;

impl Thing {
    /// A public method.
    pub fn visible(&self) -> u8 {
        7
    }
}
"""

DOC_CASES = [
    ("rustdoc accepts documentation whose links resolve", False, DOC_CLEAN),
    ("rustdoc rejects public documentation linking to a private item", True, DOC_PRIVATE_LINK),
    ("rustdoc rejects public documentation linking to an absent item", True, DOC_BROKEN_LINK),
]


def run_doc_case(tmp: str, name: str, expect_fail: bool, lib: str) -> tuple[bool, str]:
    """Drive the real G15 over a fixture workspace and require the stated verdict.

    Both directions are required. A gate that cannot be made to fail proves nothing:
    the whole reason this gate exists is that a broken-documentation tree reported
    green, so a positive-only self-test would have passed just as well.
    """
    root = os.path.join(tmp, "doc-case")
    shutil.rmtree(root, ignore_errors=True)
    fx = DocFixture(root, lib)
    result = fx.gate()
    rejected = result.returncode != 0
    if rejected == expect_fail:
        return True, ""
    return (
        False,
        f"{name}\n     expected G15 to "
        f"{'REJECT' if expect_fail else 'ACCEPT'} the fixture, and it "
        f"{'rejected' if rejected else 'accepted'}\n"
        f"     gate output:\n{result.stdout}\n{result.stderr}",
    )


# --------------------------------------------------------------------------
# Case table
# --------------------------------------------------------------------------

# (name, gate, relative path, source, expect_fail)
#
# `expect_fail` is the gate's own verdict: True means the gate must reject the fixture.
G2D_CASES: list[tuple[str, str, str, bool]] = [
    # ---- the three reproduced bypasses, each of which the old gate missed ----------
    (
        "bypass 1: a comment mentioning #[cfg(test)] must not switch the gate off",
        "G2d",
        "crates/orxnud-capability/src/a.rs",
        True,
    ),
    (
        "bypass 2: CapabilityInvocation::authorise in production code",
        "G2d",
        "crates/orxnud-capability/src/a.rs",
        True,
    ),
    (
        "bypass 3: minting in examples/, which cargo compiles but the old find skipped",
        "G2d",
        "crates/orxnud-capability/examples/a.rs",
        True,
    ),
    # ---- equivalent spellings of minting -----------------------------------------
    ("a bare `authorise(..)` call", "G2d", "crates/orxnud-capability/src/a.rs", True),
    (
        "an imported associated function: use CapabilityInvocation::authorise;",
        "G2d",
        "crates/orxnud-capability/src/a.rs",
        True,
    ),
    (
        "a fully qualified path: orxnud_policy::CapabilityInvocation::authorise(..)",
        "G2d",
        "crates/orxnud-capability/src/a.rs",
        True,
    ),
    ("a type alias for the authority type", "G2d", "crates/orxnud-capability/src/a.rs", True),
    (
        "AuthorisationProof::issue from another crate",
        "G2d",
        "crates/orxnud-capability/src/a.rs",
        True,
    ),
    (
        "benches/ is production-reachable code too",
        "G2d",
        "crates/orxnud-capability/benches/b.rs",
        True,
    ),
    # ---- legitimate code that must keep working -----------------------------------
    (
        "a real #[cfg(test)] module may mint authority to build a fixture",
        "G2d",
        "crates/orxnud-capability/src/a.rs",
        False,
    ),
    (
        "a doc comment mentioning #[cfg(test)] is not an attribute",
        "G2d",
        "crates/orxnud-capability/src/a.rs",
        False,
    ),
    (
        "a string literal containing #[cfg(test)] is not an attribute",
        "G2d",
        "crates/orxnud-capability/src/a.rs",
        False,
    ),
    (
        "documentation naming cfg(target_os) and env::consts::OS is prose, not a branch",
        "G2d",
        "crates/orxnud-domain/src/platform.rs",
        False,
    ),
    (
        "a capability crate may take a CapabilityInvocation as an argument",
        "G2d",
        "crates/orxnud-capability/src/a.rs",
        False,
    ),
    (
        "a nested module inside a test module may mint authority",
        "G2d",
        "crates/orxnud-capability/src/a.rs",
        False,
    ),
    (
        "a violation AFTER a nested block inside a test module is still test-only",
        "G2d",
        "crates/orxnud-capability/src/a.rs",
        False,
    ),
    (
        "#[cfg(all(test, unix))] is test-only",
        "G2d",
        "crates/orxnud-capability/src/a.rs",
        False,
    ),
]

# `#[cfg(any(test, unix))]` is *production* code that happens to run in tests. Treating
# it as test-only would silently exempt production code from the gate, so it is a
# must-fail case rather than a must-pass one.
G2D_ANY_TEST_CASES: list[tuple[str, str, str, bool]] = [
    (
        "#[cfg(any(test, unix))] is production code and must NOT be exempt",
        "G2d",
        "crates/orxnud-capability/src/a.rs",
        True,
    ),
]

G3_CASES: list[tuple[str, str, str, bool]] = [
    ("cfg(target_os = ...)", "G3", "crates/orxnud-task/src/a.rs", True),
    ("cfg(not(target_os = \"windows\"))", "G3", "crates/orxnud-task/src/a.rs", True),
    (
        "cfg(any(target_os = \"linux\", target_os = \"macos\"))",
        "G3",
        "crates/orxnud-task/src/a.rs",
        True,
    ),
    ("cfg(all(target_os = \"linux\", unix))", "G3", "crates/orxnud-task/src/a.rs", True),
    ("cfg(not(unix))", "G3", "crates/orxnud-task/src/a.rs", True),
    ("cfg(any(unix, target_os = \"windows\"))", "G3", "crates/orxnud-task/src/a.rs", True),
    ("cfg(not(any(target_os = \"windows\", unix)))", "G3", "crates/orxnud-task/src/a.rs", True),
    (
        "cfg(all(any(target_os = \"linux\"), not(unix)))",
        "G3",
        "crates/orxnud-task/src/a.rs",
        True,
    ),
    ("cfg_attr(not(unix), allow(unused))", "G3", "crates/orxnud-task/src/a.rs", True),
    (
        "cfg_attr(any(target_os = \"linux\"), path = \"...\")",
        "G3",
        "crates/orxnud-task/src/a.rs",
        True,
    ),
    ("cfg(target_family = \"wasm\")", "G3", "crates/orxnud-task/src/a.rs", True),
    ("cfg(target_arch = \"x86_64\")", "G3", "crates/orxnud-task/src/a.rs", True),
    ("env::consts::OS read in code", "G3", "crates/orxnud-task/src/a.rs", True),
    ("std::os::unix::fs in an import", "G3", "crates/orxnud-task/src/a.rs", True),
    ("std::os::windows::process in an import", "G3", "crates/orxnud-task/src/a.rs", True),
    # a predicate split across lines is the same predicate
    (
        "a predicate split across lines",
        "G3",
        "crates/orxnud-task/src/a.rs",
        True,
    ),
    # ---- must pass ---------------------------------------------------------------
    ("#[cfg(test)] is not a platform branch", "G3", "crates/orxnud-task/src/a.rs", False),
    (
        "#[cfg(feature = \"x\")] is not a platform branch",
        "G3",
        "crates/orxnud-task/src/a.rs",
        False,
    ),
    ("cfg(feature = \"extra\") is not a platform branch", "G3", "crates/orxnud-task/src/a.rs", False),
    ("#[cfg(debug_assertions)] is not a platform branch", "G3", "crates/orxnud-task/src/a.rs", False),
    (
        "documentation that names every platform form is prose",
        "G3",
        "crates/orxnud-task/src/a.rs",
        False,
    ),
    (
        "a string literal containing cfg(target_os = \"linux\")",
        "G3",
        "crates/orxnud-task/src/a.rs",
        False,
    ),
    (
        "a raw string containing a platform predicate",
        "G3",
        "crates/orxnud-task/src/a.rs",
        False,
    ),
    (
        "platform implementation inside a designated platform crate",
        "G3",
        "crates/orxnud-platform-fs/src/a.rs",
        False,
    ),
]


# --------------------------------------------------------------------------
# G16 -- the migration snapshot path
# --------------------------------------------------------------------------
#
# G16 is the only one of these three gates whose subject is a *method choice* rather than
# a symbol. `migrate(path)` snapshots first; `migrate_ephemeral()` does not. Both end in the
# same migrations and the same `schema_meta`, so nothing a test executes can tell them apart
# -- which is exactly why the gate reads source, and why these cases are about the
# classifier (production vs test, code vs prose) rather than about behaviour.
#
# The fixture must contain a plausible `migration.rs` carrying both methods, because G16's
# drift check reads it: a fixture without one would fail the drift check rather than the
# case under test, and every case here would "fail" for the same wrong reason.

G16_MIGRATION_SRC = """
//! Production code reaches the schema through `MigrationRunner::migrate`.

impl MigrationRunner<'_> {
    /// Takes and verifies its own snapshot.
    pub fn migrate(&self, db_path: &std::path::Path) -> Result<Vec<u32>, MigrationError> {
        let snapshot = Backup::take(self.conn, db_path)?;
        match self.migrate_ephemeral() {
            Ok(applied) => {
                snapshot.discard();
                Ok(applied)
            }
            Err(e) => Err(MigrationError::RecoveryRequired { source: Box::new(e), snapshot: snapshot.path().to_path_buf() }),
        }
    }

    /// Applies pending migrations with no durable copy to protect.
    pub fn migrate_ephemeral(&self) -> Result<Vec<u32>, MigrationError> {
        Ok(Vec::new())
    }
}
"""

G16_CASES: list[tuple[str, str, str, bool]] = [
    # ---- must fail ---------------------------------------------------------------
    (
        "G16: production code calling migrate_ephemeral in orxnud-task",
        "G16",
        "crates/orxnud-task/src/bad.rs",
        True,
    ),
    (
        "G16: production code calling migrate_ephemeral in orxnud-daemon",
        "G16",
        "crates/orxnud-daemon/src/bad.rs",
        True,
    ),
    (
        "G16: a fully qualified migrate_ephemeral is still a call",
        "G16",
        "crates/orxnud-task/src/bad.rs",
        True,
    ),
    (
        "G16: an imported `use ...::migrate_ephemeral;` then called bare",
        "G16",
        "crates/orxnud-task/src/bad.rs",
        True,
    ),
    (
        "G16: a free function wrapping the call does not launder it",
        "G16",
        "crates/orxnud-task/src/bad.rs",
        True,
    ),
    (
        "G16: #[cfg(any(test, unix))] is production code and must NOT be exempt",
        "G16",
        "crates/orxnud-task/src/bad.rs",
        True,
    ),
    (
        "G16: an example is production-reachable and must NOT be exempt",
        "G16",
        "crates/orxnud-task/examples/bad.rs",
        True,
    ),
    (
        "G16: benches/ is production-reachable and must NOT be exempt",
        "G16",
        "crates/orxnud-task/benches/bad.rs",
        True,
    ),
    (
        "G16: migration.rs gaining a second production call beyond the two allowed",
        "G16",
        "crates/orxnud-store/src/migration.rs",
        True,
    ),
    (
        "G16: MigrationRunner::run(snapshot_verified: bool) is drift and must be rejected",
        "G16",
        "crates/orxnud-store/src/migration.rs",
        True,
    ),
    (
        "G16: migrate_ephemeral being renamed away is drift and must be rejected",
        "G16",
        "crates/orxnud-store/src/migration.rs",
        True,
    ),
    # ---- schema DDL in production source ----
    (
        "G16: production code applying CREATE TABLE",
        "G16",
        "crates/orxnud-task/src/bad.rs",
        True,
    ),
    (
        "G16: production code applying DROP TABLE",
        "G16",
        "crates/orxnud-daemon/src/bad.rs",
        True,
    ),
    (
        "G16: DDL held in a constant is still DDL in production source",
        "G16",
        "crates/orxnud-task/src/bad.rs",
        True,
    ),
    # ---- must pass ---------------------------------------------------------------
    (
        "G16: a line comment describing a migration is prose, not DDL",
        "G16",
        "crates/orxnud-task/src/good.rs",
        False,
    ),
    (
        "G16: a #[cfg(test)] test may create a table",
        "G16",
        "crates/orxnud-task/src/good.rs",
        False,
    ),
    (
        "G16: production code calling migrate(path) is the safe path",
        "G16",
        "crates/orxnud-task/src/good.rs",
        False,
    ),
    (
        "G16: a real #[cfg(test)] module may use migrate_ephemeral to build a fixture",
        "G16",
        "crates/orxnud-task/src/good.rs",
        False,
    ),
    (
        "G16: a #[test] fn outside a cfg(test) module is still a test",
        "G16",
        "crates/orxnud-task/src/good.rs",
        False,
    ),
    (
        "G16: documentation naming migrate_ephemeral is prose, not a call",
        "G16",
        "crates/orxnud-store/src/migration.rs",
        False,
    ),
    (
        # In `migration.rs`, not `good.rs`: the fixture body *is* the migration module, so
        # the two legitimate occurrences it contains are the ones the exemption covers.
        # Written to `good.rs` the same text would carry a definition plus an internal
        # call in a crate allowed none, and the case would be testing the wrong thing.
        "G16: a string literal containing migrate_ephemeral is not a call",
        "G16",
        "crates/orxnud-store/src/migration.rs",
        False,
    ),
]


G16_GOOD = """
pub fn safe(db_path: &std::path::Path, conn: &rusqlite::Connection) {
    let _ = orxnud_store::migration::MigrationRunner::new(conn).migrate(db_path);
}

#[cfg(test)]
mod tests {
    use orxnud_store::migration::MigrationRunner;

    /// A fixture has no durable copy, so there is nothing to snapshot.
    fn fixture() -> rusqlite::Connection {
        let c = rusqlite::Connection::open_in_memory().unwrap();
        MigrationRunner::new(&c).migrate_ephemeral().unwrap();
        c
    }

    #[test]
    fn bare_test_attr() {
        let c = rusqlite::Connection::open_in_memory().unwrap();
        MigrationRunner::new(&c).migrate_ephemeral().unwrap();
    }
}

#[cfg(any(test, unix))]
fn platform_production(conn: &rusqlite::Connection) {
    let _ = orxnud_store::migration::MigrationRunner::new(conn).migrate(std::path::Path::new("db"));
}
"""

G16_BAD_FORMS: dict[str, str] = {
    "G16: production code calling migrate_ephemeral in orxnud-task": """
pub fn production(conn: &rusqlite::Connection) {
    let _ = orxnud_store::migration::MigrationRunner::new(conn).migrate_ephemeral();
}
""",
    "G16: production code calling migrate_ephemeral in orxnud-daemon": """
pub fn production(conn: &rusqlite::Connection) {
    let _ = orxnud_store::migration::MigrationRunner::new(conn).migrate_ephemeral();
}
""",
    "G16: a fully qualified migrate_ephemeral is still a call": """
pub fn production(conn: &rusqlite::Connection) {
    let _ = orxnud_store::migration::MigrationRunner::migrate_ephemeral(conn);
}
""",
    "G16: an imported `use ...::migrate_ephemeral;` then called bare": """
use orxnud_store::migration::MigrationRunner::migrate_ephemeral;

pub fn production(conn: &rusqlite::Connection) {
    let _ = migrate_ephemeral(conn);
}
""",
    "G16: a free function wrapping the call does not launder it": """
pub fn migrate_cheaply(conn: &rusqlite::Connection) -> Vec<u32> {
    orxnud_store::migration::MigrationRunner::new(conn).migrate_ephemeral().unwrap_or_default()
}

pub fn production(conn: &rusqlite::Connection) {
    let _ = migrate_cheaply(conn);
}
""",
    "G16: #[cfg(any(test, unix))] is production code and must NOT be exempt": """
#[cfg(any(test, unix))]
pub fn production(conn: &rusqlite::Connection) {
    let _ = orxnud_store::migration::MigrationRunner::new(conn).migrate_ephemeral();
}
""",
    "G16: an example is production-reachable and must NOT be exempt": """
fn main() {
    let c = rusqlite::Connection::open_in_memory().unwrap();
    let _ = orxnud_store::migration::MigrationRunner::new(&c).migrate_ephemeral();
}
""",
    "G16: benches/ is production-reachable and must NOT be exempt": """
fn bench(c: &rusqlite::Connection) {
    let _ = orxnud_store::migration::MigrationRunner::new(c).migrate_ephemeral();
}
""",
}

G16_DRIFT_FORMS: dict[str, str] = {
    "G16: migration.rs gaining a second production call beyond the two allowed": G16_MIGRATION_SRC
    + """
fn another_way_in(conn: &rusqlite::Connection) {
    let _ = MigrationRunner::new(conn).migrate_ephemeral();
}
""",
    "G16: MigrationRunner::run(snapshot_verified: bool) is drift and must be rejected": """
impl MigrationRunner<'_> {
    pub fn migrate(&self, db_path: &std::path::Path) -> Result<Vec<u32>, MigrationError> {
        self.run(true)
    }

    /// The S-11/F-26 trust-me API.
    pub fn run(&self, snapshot_verified: bool) -> Result<Vec<u32>, MigrationError> {
        Ok(Vec::new())
    }

    pub fn migrate_ephemeral(&self) -> Result<Vec<u32>, MigrationError> {
        Ok(Vec::new())
    }
}
""",
    "G16: migrate_ephemeral being renamed away is drift and must be rejected": """
impl MigrationRunner<'_> {
    pub fn migrate(&self, db_path: &std::path::Path) -> Result<Vec<u32>, MigrationError> {
        self.migrate_unchecked()
    }

    /// Renamed, so the gate's name would match nothing.
    pub fn migrate_unchecked(&self) -> Result<Vec<u32>, MigrationError> {
        Ok(Vec::new())
    }
}
""",
}

G16_BAD_FORMS.update({
    "G16: production code applying CREATE TABLE": """
pub fn production(conn: &rusqlite::Connection) {
    let _ = conn.execute_batch("CREATE TABLE sneaky (id INTEGER PRIMARY KEY)");
}
""",
    "G16: production code applying DROP TABLE": """
pub fn production(conn: &rusqlite::Connection) {
    let _ = conn.execute_batch("DROP TABLE tasks");
}
""",
    "G16: DDL held in a constant is still DDL in production source": """
/// A ready-to-run schema change. Holding it in a const does not execute it --
/// and executing it anywhere in production is the thing being refused.
const BYPASS: &str = "ALTER TABLE tasks ADD COLUMN sneaky TEXT";
""",
})

G16_MUST_PASS_FORMS: dict[str, str] = {
    "G16: a line comment describing a migration is prose, not DDL": G16_GOOD + """
// The old migration ran CREATE TABLE tasks; it is superseded by schema.rs.
pub fn production(conn: &rusqlite::Connection) {
    let _ = orxnud_store::migration::MigrationRunner::new(conn)
        .migrate(std::path::Path::new("db"));
}
""",
    "G16: a #[cfg(test)] test may create a table": """
#[cfg(test)]
mod tests {
    #[test]
    fn builds_a_fixture_schema() {
        let c = rusqlite::Connection::open_in_memory().unwrap();
        c.execute_batch("CREATE TABLE IF NOT EXISTS scratch (id INTEGER);")
            .unwrap();
    }
}
""",
    "G16: production code calling migrate(path) is the safe path": G16_GOOD,
    "G16: a real #[cfg(test)] module may use migrate_ephemeral to build a fixture": G16_GOOD,
    "G16: a #[test] fn outside a cfg(test) module is still a test": G16_GOOD,
    "G16: documentation naming migrate_ephemeral is prose, not a call": G16_MIGRATION_SRC
    + """
/// The unprotected entry point is `migrate_ephemeral`; it is refused in production code by
/// this gate, and the check reads `MigrationRunner::migrate_ephemeral` as text.
pub const NOTE: &str = "call migrate_ephemeral to skip the snapshot";
""",
    "G16: a string literal containing migrate_ephemeral is not a call": G16_MIGRATION_SRC
    + """
pub const NOTE: &str = "migrate_ephemeral";

pub fn production(conn: &rusqlite::Connection) {
    let _ = MigrationRunner::new(conn).migrate(std::path::Path::new("db"));
}
""",
}


def g16_source(name: str) -> str:
    """The fixture source for a G16 case.

    `crates/orxnud-store/src/migration.rs` is the drift check's subject, so the fixture
    always contains the baseline `G16_MIGRATION_SRC` and the case under test is written
    *over* it only when that file is the subject.
    """
    for table in (G16_BAD_FORMS, G16_DRIFT_FORMS, G16_MUST_PASS_FORMS):
        if name in table:
            return table[name]
    raise KeyError(name)


def run_g16_case(tmp: str, name: str, gate: str, rel: str, expect_fail: bool) -> tuple[bool, str]:
    root = os.path.join(tmp, "g16case")
    shutil.rmtree(root, ignore_errors=True)
    fx = Fixture(root)
    # The baseline every case starts from, so a failure is about the case and not about a
    # missing subject for the drift check.
    fx.write("crates/orxnud-store/src/migration.rs", G16_MIGRATION_SRC)
    fx.write("crates/orxnud-task/src/conformance/power_loss.rs", "")
    fx.write(rel, g16_source(name))
    result = fx.gate(gate)
    rejected = result.returncode != 0
    if rejected == expect_fail:
        return True, ""
    return (
        False,
        f"{name}\n     expected the gate to "
        f"{'REJECT' if expect_fail else 'ACCEPT'}, and it "
        f"{'rejected' if rejected else 'accepted'}\n"
        f"     gate output:\n{result.stdout}\n{result.stderr}",
    )


G17_CASES: list[tuple[str, str, str, bool]] = [
    # ---- must fail ---------------------------------------------------------------
    ("G17: a production open with no lease above it", "G17", "crates/orxnud-task/src/a.rs", True),
    ("G17: a production open in a nested scope still counts", "G17", "crates/orxnud-task/src/a.rs", True),
    ("G17: an already-qualified rusqlite::Connection::open is still an open", "G17", "crates/orxnud-daemon/src/a.rs", True),
    ("G17: a fully qualified path with no lease above it", "G17", "crates/orxnud-task/src/a.rs", True),
    # Property 2: the unchecked-lease route.
    ("G17: a production exclusive unchecked lease bypasses the recovery check", "G17", "crates/orxnud-store/src/backup.rs", True),
    ("G17: a production shared unchecked lease bypasses the recovery check", "G17", "crates/orxnud-store/src/backup.rs", True),
    ("G17: an unchecked lease in production code with no open at all", "G17", "crates/orxnud-store/src/backup.rs", True),
    ("G17: an unchecked lease hidden next to a test item is still caught", "G17", "crates/orxnud-store/src/backup.rs", True),
    # Scanner regressions: production code adjacent to test items must stay visible.
    ("G17: a production open before a test function is still caught", "G17", "crates/orxnud-task/src/a.rs", True),
    ("G17: a production open after a test function is still caught", "G17", "crates/orxnud-task/src/a.rs", True),
    ("G17: a production open after a wrapped test signature is still caught", "G17", "crates/orxnud-task/src/a.rs", True),
    ("G17: a production open after a use group is still caught", "G17", "crates/orxnud-task/src/a.rs", True),
    ("G17: a production open after a raw string is still caught", "G17", "crates/orxnud-task/src/a.rs", True),
    ("G17: a production open after a nested comment is still caught", "G17", "crates/orxnud-task/src/a.rs", True),
    ("G17: an unguarded call to the recovery installer is still caught", "G17", "crates/orxnud-store/src/task_repo.rs", True),
    # Scanner regressions: an attribute whose item is not keyword-introduced -- a
    # `use`, a macro invocation, a statement -- used to be attributed to a *later*
    # item, whose body was then blanked. The production code after it vanished
    # from the gate's view. These pin the corrected behaviour.
    ("G17: a production open after a cfg(test) macro invocation is still caught", "G17", "crates/orxnud-task/src/a.rs", True),
    ("G17: a production open after a keyword-free cfg(test) macro invocation is still caught", "G17", "crates/orxnud-task/src/a.rs", True),
    ("G17: a production open after a cfg(test) use item is still caught", "G17", "crates/orxnud-task/src/a.rs", True),
    ("G17: a production open after a cfg(test) statement is still caught", "G17", "crates/orxnud-task/src/a.rs", True),
    # The derived-open exemption, in both directions: an open of a file that is
    # not the database is accepted, and an open of the database itself in the
    # same file is still refused.
    ("G17: an open of a derived file is exempt", "G17", "crates/orxnud-store/src/backup.rs", False),
    ("G17: an open of the live database in the exempted file is still refused", "G17", "crates/orxnud-store/src/backup.rs", True),
    # ---- must pass ---------------------------------------------------------------
    ("G17: acquire then open is the guarded pattern", "G17", "crates/orxnud-task/src/a.rs", False),
    ("G17: an in-memory database is not a file", "G17", "crates/orxnud-task/src/a.rs", False),
    ("G17: a #[test] function's opens are not production", "G17", "crates/orxnud-task/src/a.rs", False),
    ("G17: a #[cfg(test)] function's opens are not production", "G17", "crates/orxnud-task/src/a.rs", False),
    ("G17: a #[cfg(test)] mod's opens are not production", "G17", "crates/orxnud-task/src/a.rs", False),
    ("G17: the recovery module may use the unchecked lease", "G17", "crates/orxnud-store/src/recovery.rs", False),
    ("G17: a test-only power loss helper is not production", "G17", "crates/orxnud-task/src/a.rs", False),
    ("G17: a cfg(test) macro invocation's opens are not production", "G17", "crates/orxnud-task/src/a.rs", False),
]

G17_BAD_FORMS: dict[str, str] = {
    "G17: a production open with no lease above it": """
pub fn production() {
    let _c = rusqlite::Connection::open("/var/lib/orxnud/state.db");
}
""",
    "G17: a production open in a nested scope still counts": """
pub fn production(path: &std::path::Path) {
    {
        let _c = rusqlite::Connection::open(path);
    }
}
""",
    "G17: an already-qualified rusqlite::Connection::open is still an open": """
pub fn production(path: &std::path::Path) {
    let _c = rusqlite::Connection::open(path);
}
""",
    "G17: a fully qualified path with no lease above it": """
pub fn production() {
    let _c = rusqlite::Connection::open_with_flags("/var/lib/orxnud/state.db", rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY);
}
""",
    # -- property 2: the unchecked-lease route -------------------------------
    # `acquire_*_unchecked` takes the lease with the recovery-intent check
    # deliberately skipped. It exists so `recovery.rs` can complete a restore
    # without recursing into the check that triggered it. Any other production
    # caller can take a lease and open a database whose restore intent was never
    # consulted, which is precisely the hole G17's second property closes.
    "G17: a production exclusive unchecked lease bypasses the recovery check": """
pub fn production(path: &std::path::Path) {
    let _lease = crate::ownership::acquire_exclusive_unchecked(path);
    let _c = rusqlite::Connection::open(path);
}
""",
    "G17: a production shared unchecked lease bypasses the recovery check": """
pub fn production(path: &std::path::Path) {
    let _lease = crate::ownership::acquire_shared_unchecked(path);
    let _c = rusqlite::Connection::open(path);
}
""",
    "G17: an unchecked lease in production code with no open at all": """
pub fn production(path: &std::path::Path) {
    let _lease = crate::ownership::acquire_exclusive_unchecked(path);
}
""",
    "G17: an unchecked lease hidden next to a test item is still caught": """
#[cfg(test)]
fn a_test() {
    let _c = rusqlite::Connection::open("/tmp/scratch.db");
}

pub fn production(path: &std::path::Path) {
    let _lease = crate::ownership::acquire_exclusive_unchecked(path);
}
""",
    # -- scanner regressions -------------------------------------------------
    "G17: a production open before a test function is still caught": """
pub fn production(path: &std::path::Path) {
    let _c = rusqlite::Connection::open(path);
}

#[test]
fn a_test() {
    let _c = rusqlite::Connection::open("/tmp/scratch.db");
}
""",
    "G17: a production open after a test function is still caught": """
#[test]
fn a_test() {
    let _c = rusqlite::Connection::open("/tmp/scratch.db");
}

pub fn production(path: &std::path::Path) {
    let _c = rusqlite::Connection::open(path);
}
""",
    "G17: a production open after a wrapped test signature is still caught": """
#[test]
fn a_test_with_a_wrapped_signature(
    path: &std::path::Path,
) {
    let _c = rusqlite::Connection::open("/tmp/scratch.db");
}

pub fn production(path: &std::path::Path) {
    let _c = rusqlite::Connection::open(path);
}
""",
    "G17: a production open after a use group is still caught": """
use super::{A, B};

#[test]
fn a_test() {
    let _c = rusqlite::Connection::open("/tmp/scratch.db");
}

pub fn production(path: &std::path::Path) {
    let _c = rusqlite::Connection::open(path);
}
""",
    "G17: a production open after a raw string is still caught": """
pub fn production(path: &std::path::Path) {
    let _c = rusqlite::Connection::open(path);
}

fn a_helper() {
    let _raw = r#"{"capability":"filesystem/write-text"}"#;
    let _more = r##"a { b "# c"##;
}
""",
    "G17: an unguarded call to the recovery installer is still caught": """
pub fn production(path: &std::path::Path) {
    let _ = crate::recovery::install_staged(path, path, "digest");
}
""",
    "G17: a production open after a nested comment is still caught": """
pub fn production(path: &std::path::Path) {
    let _c = rusqlite::Connection::open(path);
}

/* outer /* inner { */ still a comment */
fn a_helper() {}
""",
    # -- scanner regressions: an attribute on an item that is not
    #    keyword-introduced must not swallow the production code after it.
    "G17: a production open after a cfg(test) macro invocation is still caught": """
#[cfg(test)]
std::thread_local! {
    static SEAMS: RefCell<u8> = const { RefCell::new(0) };
}

pub fn production(path: &std::path::Path) {
    let _c = rusqlite::Connection::open(path);
}
""",
    # The same, with a macro body that contains no item keyword. The keyword
    # search used to land on a *later* item here, which is how the production
    # code after the macro disappeared from the gate's view.
    "G17: a production open after a keyword-free cfg(test) macro invocation is still caught": """
#[cfg(test)]
thread_local! {
    SEAMS.with(|_| ());
}

pub fn production(path: &std::path::Path) {
    let _c = rusqlite::Connection::open(path);
}
""",
    "G17: a production open after a cfg(test) use item is still caught": """
#[cfg(test)]
use std::cell::RefCell;

pub fn production(path: &std::path::Path) {
    let _c = rusqlite::Connection::open(path);
}
""",
    "G17: a production open after a cfg(test) statement is still caught": """
pub fn helper() {
    #[cfg(test)]
    seams::check(1);
}

pub fn production(path: &std::path::Path) {
    let _c = rusqlite::Connection::open(path);
}
""",
    # -- the derived-open exemption, in both directions.
    "G17: an open of the live database in the exempted file is still refused": """
pub fn production(db_path: &std::path::Path) {
    let _c = rusqlite::Connection::open(db_path);
}
""",
}

G17_GOOD = """
pub fn guarded(path: &std::path::Path) {
    let _lease = crate::ownership::acquire_shared(path);
    let _c = rusqlite::Connection::open(path);
}

pub fn in_memory() {
    let _c = rusqlite::Connection::open_in_memory();
}

#[test]
fn a_test_may_open_a_scratch_database() {
    let _c = rusqlite::Connection::open("/tmp/scratch.db");
}

#[cfg(test)]
fn also_a_test() {
    let _c = rusqlite::Connection::open("/tmp/scratch2.db");
}

#[cfg(test)]
mod tests {
    #[test]
    fn inside_a_test_mod() {
        let _c = rusqlite::Connection::open("/tmp/scratch3.db");
    }
}
"""

G17_MUST_PASS_FORMS: dict[str, str] = {
    "G17: acquire then open is the guarded pattern": G17_GOOD,
    "G17: an in-memory database is not a file": G17_GOOD,
    "G17: a #[test] function's opens are not production": G17_GOOD,
    "G17: a #[cfg(test)] function's opens are not production": G17_GOOD,
    "G17: a #[cfg(test)] mod's opens are not production": G17_GOOD,
    # The legitimate use of the unchecked lease: `recovery.rs` completes a restore
    # without recursing into the check that triggered it. It is the one module
    # allowed to call it.
    "G17: the recovery module may use the unchecked lease": """
pub fn complete(path: &std::path::Path) {
    let _lease = crate::ownership::acquire_exclusive_unchecked(path);
}
""",
    # The test-only power-loss helper: it opens a database to prove the crash
    # behaviour, and it is not production code.
    "G17: a test-only power loss helper is not production": """
#[cfg(test)]
mod power_loss {
    pub fn crash_point(path: &std::path::Path) {
        let _c = rusqlite::Connection::open(path);
    }
}
""",
    # A macro invocation under `#[cfg(test)]`: the whole invocation is test-only,
    # including the open inside it.
    "G17: a cfg(test) macro invocation's opens are not production": """
#[cfg(test)]
std::thread_local! {
    static SEAMS: RefCell<rusqlite::Connection> =
        const { RefCell::new(rusqlite::Connection::open("/tmp/scratch.db").unwrap()) };
}
""",
    # An open of a file that is *not* the database the ownership boundary
    # protects: the pre-migration snapshot, here named `dst_path`.
    "G17: an open of a derived file is exempt": """
pub fn take_into(dst_path: &std::path::Path) {
    let _c = rusqlite::Connection::open(dst_path);
}
""",
}


def g17_source(name: str) -> str:
    return G17_BAD_FORMS.get(name) or G17_MUST_PASS_FORMS[name]


def run_g17_case(tmp: str, name: str, gate: str, rel: str, expect_fail: bool) -> tuple[bool, str]:
    root = os.path.join(tmp, "g17case")
    shutil.rmtree(root, ignore_errors=True)
    fx = Fixture(root)
    # The exemptions the gate names, so the fixture is not rejected for their absence.
    for exempt in ("orxnud-store/src/ownership.rs", "orxnud-store/src/recovery.rs"):
        fx.write(f"crates/{exempt}", "")
    fx.write(rel, g17_source(name))
    result = fx.gate(gate)
    rejected = result.returncode != 0
    if rejected == expect_fail:
        return True, ""
    return False, f"{name}\n     expected {'REJECT' if expect_fail else 'ACCEPT'}, \
rejected={rejected}\n{result.stdout}\n{result.stderr}"


def source_for(name: str) -> str:
    """The fixture source for a named case."""
    table = {
        # --- G2d must-fail ---
        "bypass 1: a comment mentioning #[cfg(test)] must not switch the gate off": """
// The test module uses #[cfg(test)] later.
use orxnud_policy::CapabilityInvocation;

fn production() {
    let _ = CapabilityInvocation::authorise(&(), 1);
}
""",
        "bypass 2: CapabilityInvocation::authorise in production code": """
use orxnud_policy::CapabilityInvocation;

fn production() {
    let _ = CapabilityInvocation::authorise(&(), 1);
}
""",
        "bypass 3: minting in examples/, which cargo compiles but the old find skipped": """
use orxnud_policy::CapabilityInvocation;

fn main() {
    let _ = CapabilityInvocation::authorise(&(), 1);
}
""",
        "a bare `authorise(..)` call": """
fn production() {
    let _ = authorise(&(), 1);
}
""",
        "an imported associated function: use CapabilityInvocation::authorise;": """
use orxnud_policy::CapabilityInvocation::authorise;

fn production() {
    let _ = authorise(&(), 1);
}
""",
        "a fully qualified path: orxnud_policy::CapabilityInvocation::authorise(..)": """
fn production() {
    let _ = orxnud_policy::CapabilityInvocation::authorise(&(), 1);
}
""",
        "a type alias for the authority type": """
use orxnud_policy::CapabilityInvocation as Invocation;

fn production() {
    let _ = Invocation::authorise(&(), 1);
}
""",
        "AuthorisationProof::issue from another crate": """
fn production() {
    let _ = orxnud_policy::AuthorisationProof::issue("v1");
}
""",
        "benches/ is production-reachable code too": """
fn bench() {
    let _ = orxnud_policy::CapabilityInvocation::authorise(&(), 1);
}
""",
        "#[cfg(any(test, unix))] is production code and must NOT be exempt": """
#[cfg(any(test, unix))]
fn production() {
    let _ = orxnud_policy::CapabilityInvocation::authorise(&(), 1);
}
""",
        # --- G2d must-pass ---
        "a real #[cfg(test)] module may mint authority to build a fixture": """
#[cfg(test)]
mod tests {
    use orxnud_policy::CapabilityInvocation;

    fn fixture() -> CapabilityInvocation {
        CapabilityInvocation::authorise(&(), 1)
    }
}
""",
        "a doc comment mentioning #[cfg(test)] is not an attribute": """
/// This module documents its own shape and mentions #[cfg(test)] in passing.
pub fn production() {}
""",
        "a string literal containing #[cfg(test)] is not an attribute": """
const NOTE: &str = "#[cfg(test)] mod tests { }";

pub fn production() {}
""",
        "documentation naming cfg(target_os) and env::consts::OS is prose, not a branch": """
//! A portable core must not contain `cfg(target_os = "linux")`, nor `cfg(not(unix))`,
//! nor a read of `env::consts::OS`. Naming the rule here is not a violation of it.
pub fn production() {}
""",
        "a capability crate may take a CapabilityInvocation as an argument": """
use orxnud_policy::CapabilityInvocation;

/// Execute an invocation that policy has already authorised.
pub fn execute(invocation: &CapabilityInvocation) -> u32 {
    invocation.step()
}
""",
        "a nested module inside a test module may mint authority": """
#[cfg(test)]
mod tests {
    mod deeper {
        use orxnud_policy::CapabilityInvocation;

        pub fn fixture() -> CapabilityInvocation {
            CapabilityInvocation::authorise(&(), 1)
        }
    }

    #[test]
    fn it_builds() {
        assert_eq!(deeper::fixture().step(), 1);
    }
}
""",
        "a violation AFTER a nested block inside a test module is still test-only": """
#[cfg(test)]
mod tests {
    // A nested block, so that a region matcher which ends at the first closing
    // brace would stop here -- before the violation below, and therefore expose it.
    mod deeper {
        pub fn helper() -> u32 {
            7
        }
    }

    use orxnud_policy::CapabilityInvocation;

    pub fn fixture() -> CapabilityInvocation {
        CapabilityInvocation::authorise(&(), 1)
    }
}
""",
        "#[cfg(all(test, unix))] is test-only": """
#[cfg(all(test, unix))]
mod unix_only_tests {
    use orxnud_policy::CapabilityInvocation;

    pub fn fixture() -> CapabilityInvocation {
        CapabilityInvocation::authorise(&(), 1)
    }
}
""",
        # --- G3 must-fail ---
        "cfg(target_os = ...)": '#[cfg(target_os = "linux")]\npub fn f() {}\n',
        "cfg(not(target_os = \"windows\"))": '#[cfg(not(target_os = "windows"))]\npub fn f() {}\n',
        "cfg(any(target_os = \"linux\", target_os = \"macos\"))": (
            '#[cfg(any(target_os = "linux", target_os = "macos"))]\npub fn f() {}\n'
        ),
        "cfg(all(target_os = \"linux\", unix))": '#[cfg(all(target_os = "linux", unix))]\npub fn f() {}\n',
        "cfg(not(unix))": "#[cfg(not(unix))]\npub fn f() {}\n",
        "cfg(any(unix, target_os = \"windows\"))": '#[cfg(any(unix, target_os = "windows"))]\npub fn f() {}\n',
        "cfg(not(any(target_os = \"windows\", unix)))": (
            '#[cfg(not(any(target_os = "windows", unix)))]\npub fn f() {}\n'
        ),
        "cfg(all(any(target_os = \"linux\"), not(unix)))": (
            '#[cfg(all(any(target_os = "linux"), not(unix)))]\npub fn f() {}\n'
        ),
        "cfg_attr(not(unix), allow(unused))": (
            "#[cfg_attr(not(unix), allow(unused))]\npub fn f() {}\n"
        ),
        "cfg_attr(any(target_os = \"linux\"), path = \"...\")": (
            '#[cfg_attr(any(target_os = "linux"), path = "/x")]\npub fn f() {}\n'
        ),
        "cfg(target_family = \"wasm\")": '#[cfg(target_family = "wasm")]\npub fn f() {}\n',
        "cfg(target_arch = \"x86_64\")": '#[cfg(target_arch = "x86_64")]\npub fn f() {}\n',
        "env::consts::OS read in code": 'pub fn f() -> &\'static str {\n    std::env::consts::OS\n}\n',
        "std::os::unix::fs in an import": "use std::os::unix::fs::PermissionsExt;\n\npub fn f() {}\n",
        "std::os::windows::process in an import": (
            "use std::os::windows::process::CommandExt;\n\npub fn f() {}\n"
        ),
        "a predicate split across lines": (
            "#[cfg(all(\n    target_os = \"linux\",\n    unix,\n))]\npub fn f() {}\n"
        ),
        # --- G3 must-pass ---
        "#[cfg(test)] is not a platform branch": "#[cfg(test)]\nmod tests {\n    pub fn f() {}\n}\n",
        "#[cfg(feature = \"x\")] is not a platform branch": '#[cfg(feature = "x")]\npub fn f() {}\n',
        "cfg(feature = \"extra\") is not a platform branch": '#[cfg(feature = "extra")]\npub fn f() {}\n',
        "#[cfg(debug_assertions)] is not a platform branch": (
            "#[cfg(debug_assertions)]\npub fn f() {}\n"
        ),
        "documentation that names every platform form is prose": """
//! `cfg(target_os = "linux")`, `cfg(not(unix))`, `cfg(any(unix, windows))`,
//! `cfg(all(target_family = "wasm", target_arch = "x86_64"))`,
//! `env::consts::OS`, `std::os::unix::fs` -- all of these are prohibited here.
pub fn f() {}
""",
        "a string literal containing cfg(target_os = \"linux\")": (
            'pub const RULE: &str = "cfg(target_os = \\"linux\\")";\n\npub fn f() {}\n'
        ),
        "a raw string containing a platform predicate": """
pub const RULE: &str = r#"#[cfg(target_os = "linux")] fn f() {}"#;

pub fn f() {}
""",
        "platform implementation inside a designated platform crate": (
            '#[cfg(target_os = "linux")]\nuse std::os::unix::fs::PermissionsExt;\n\npub fn f() {}\n'
        ),
    }
    if name not in table:
        raise KeyError(f"no fixture source for case {name!r}")
    return table[name]


# Each case mutates the authority surface in exactly one way and says whether the gate
# must reject it. The must-accept cases matter as much as the must-reject ones: a check
# that flagged an ordinary new public type would flag every constructor in the crate,
# and nobody reads a gate that always shouts.
DRIFT_CASES: list[tuple[str, str, bool]] = [
    # ---- must be rejected: the boundary has weakened --------------------------
    ("policy", "CapabilityInvocation::authorise is widened to `pub`", True),
    ("policy", "AuthorisationProof::issue is widened to `pub`", True),
    ("policy", "the minting constructor is renamed", True),
    ("policy", "the minting constructor is deleted", True),
    ("policy", "an authority type is renamed", True),
    ("policy", "an authority type is re-exported from orxnud-domain", True),
    ("capability", "CapabilityAdapter is widened to `pub`", True),
    ("capability", "AdapterBundle is widened to `pub`", True),
    ("capability", "a sealed trait is deleted", True),
    # ---- must be accepted ---------------------------------------------------
    ("policy", "an ordinary new public type with a public constructor", False),
    ("policy", "the authority surface is unchanged", False),
]


def drift_policy(case: str) -> str:
    """`orxnud-policy`'s source with its authority surface changed in one way."""
    if case.startswith("CapabilityInvocation::authorise is widened"):
        return POLICY_SRC.replace("pub(crate) fn authorise", "pub fn authorise")
    if case.startswith("AuthorisationProof::issue is widened"):
        return POLICY_SRC.replace("pub(crate) fn issue", "pub fn issue")
    if case.startswith("the minting constructor is renamed"):
        return POLICY_SRC.replace("fn authorise", "fn authorise_for_good_measure")
    if case.startswith("the minting constructor is deleted"):
        return POLICY_SRC.replace(
            """    pub(crate) fn authorise(_request: &(), step: u32) -> Self {
        Self { step }
    }
""",
            "",
        )
    if case.startswith("an authority type is renamed"):
        return POLICY_SRC.replace("CapabilityInvocation", "InvocationOfRecord")
    if case.startswith("an ordinary new public type"):
        return (
            POLICY_SRC
            + """
/// Not authority: it takes no authority type and returns none. Constructible, as any
/// ordinary public value in this crate is.
pub struct Cursor(pub u32);

impl Cursor {
    pub fn at(offset: u32) -> Self {
        Self(offset)
    }
}
"""
        )
    return POLICY_SRC


def drift_capability(case: str) -> str:
    """`orxnud-capability`'s source with its sealed traits changed in one way."""
    if case.startswith("CapabilityAdapter is widened"):
        return CAPABILITY_SRC.replace("pub(crate) trait CapabilityAdapter", "pub trait CapabilityAdapter")
    if case.startswith("AdapterBundle is widened"):
        return CAPABILITY_SRC.replace("pub(crate) trait AdapterBundle", "pub trait AdapterBundle")
    if case.startswith("a sealed trait is deleted"):
        return CAPABILITY_SRC.replace(
            """pub(crate) trait AdapterBundle {
    fn adapter(&self) -> &dyn CapabilityAdapter;
}
""",
            "",
        )
    return CAPABILITY_SRC


def mutated_domain(case: str) -> str:
    """`orxnud-domain` with authority leaking back into it."""
    if case.startswith("an authority type is re-exported"):
        return DOMAIN_SRC + (
            """
// Everything depends on orxnud-domain. A re-export here would put the minting
// constructor in reach of the whole workspace.
pub use orxnud_policy::{AuthorisationProof, CapabilityInvocation, DispatchView};
"""
        )
    return DOMAIN_SRC


def run_case(
    tmp: str,
    name: str,
    gate: str,
    rel: str,
    expect_fail: bool,
    source: str,
) -> tuple[bool, str]:
    root = os.path.join(tmp, "case")
    shutil.rmtree(root, ignore_errors=True)
    fx = Fixture(root)
    fx.write(rel, source)
    result = fx.gate(gate)
    rejected = result.returncode != 0
    if rejected == expect_fail:
        return True, ""
    return (
        False,
        f"{name}\n     expected the gate to "
        f"{'REJECT' if expect_fail else 'ACCEPT'}, and it "
        f"{'rejected' if rejected else 'accepted'}\n"
        f"     gate output:\n{result.stdout}\n{result.stderr}",
    )


# --------------------------------------------------------------------------
# Adversarial transformations
# --------------------------------------------------------------------------
#
# Every fixture above is *authored*. These are the same violations, rewritten the way an
# ordinary refactor or a well-meaning contributor would rewrite them, with no intent to
# evade anything. Each must still be rejected: if a harmless edit can turn a violation
# into a pass, the gate is enforcing a spelling rather than a rule.
#
# The first group is G2d; the second is G3.

G2D_TRANSFORMS: list[tuple[str, str]] = [
    (
        "the comment that disables the gate, moved to the top of the file",
        """
// This crate deliberately mentions #[cfg(test)] in its documentation.
use orxnud_policy::CapabilityInvocation;

fn production() {
    let _ = CapabilityInvocation::authorise(&(), 1);
}
""",
    ),
    (
        "the comment moved to the bottom, after the violation",
        """
use orxnud_policy::CapabilityInvocation;

fn production() {
    let _ = CapabilityInvocation::authorise(&(), 1);
}

// see also #[cfg(test)] below
#[cfg(test)]
mod tests {}
""",
    ),
    (
        "the test module renamed, and the disabling comment kept",
        """
// The test module uses #[cfg(test)] later.
#[cfg(test)]
mod check_all_the_things {
    use orxnud_policy::CapabilityInvocation;
    fn fixture() -> CapabilityInvocation {
        CapabilityInvocation::authorise(&(), 1)
    }
}

fn production() {
    let _ = CapabilityInvocation::authorise(&(), 1);
}
""",
    ),
    (
        "the attribute reformatted across lines",
        """
#[cfg(
    test
)]
mod tests {
    fn f() {}
}

fn production() {
    let _ = orxnud_policy::CapabilityInvocation::authorise(&(), 1);
}
""",
    ),
    (
        "a fully qualified path, and the import removed",
        """
fn production() {
    let _ = ::orxnud_policy::authority::CapabilityInvocation::authorise(&(), 1);
}
""",
    ),
    (
        "a re-exported alias",
        """
use orxnud_policy::CapabilityInvocation as Gate;

fn production() {
    let _ = Gate::authorise(&(), 1);
}
""",
    ),
    (
        "an associated-function import used bare",
        """
use orxnud_policy::CapabilityInvocation::{self as S, authorise};

fn production() {
    let _ = authorise(&(), 1);
}
""",
    ),
    (
        "the minting call inside a nested production module",
        """
mod inner {
    pub mod deeper {
        use orxnud_policy::CapabilityInvocation;
        pub fn forge() -> CapabilityInvocation {
            CapabilityInvocation::authorise(&(), 1)
        }
    }
}
""",
    ),
]

G3_TRANSFORMS: list[tuple[str, str]] = [
    (
        "a predicate split one key per line",
        """
#[cfg(all(
    target_os = "linux",
    not(feature = "x"),
    unix,
))]
pub fn f() {}
""",
    ),
    (
        "a predicate nested three deep",
        """
#[cfg(not(all(any(target_os = "linux", target_os = "macos"), unix, not(feature = "y"))))]
pub fn f() {}
""",
    ),
    (
        "a predicate reformatted with extra spaces",
        """
#[cfg ( not ( target_os = \"windows\" ) )]
pub fn f() {}
""",
    ),
    (
        "a cfg_attr whose predicate is the whole trick",
        """
#[cfg_attr(
    not(any(target_os = "linux", target_os = "macos")),
    derive(Debug)
)]
pub struct S;
""",
    ),
    (
        "a fully qualified platform constant",
        """
pub fn f() -> &'static str {
    std::env::consts::OS
}
""",
    ),
    (
        "the predicate introduced inside an otherwise clean crate",
        """
// Portable core.
pub fn f() {}
#[cfg(any(target_os = "macos", target_os = "freebsd"))]
pub fn g() {}
""",
    ),
]


# Rewrites of *legitimate* code that must keep being accepted. Without these, the
# adversarial group above is only half the story: a gate that flags a local variable
# called `target_os` is a gate that gets disabled, and the fix for that is not to weaken
# the gate but to notice it here.
G3_LEGITIMATE_TRANSFORMS: list[tuple[str, str]] = [
    (
        "a local variable that merely looks like a platform key",
        """
pub fn f() {
    let target_os = "linux";
    let unix = true;
    let _ = (target_os, unix);
}
""",
    ),
    (
        "a function parameter named windows",
        """
pub fn f(windows: bool) -> bool {
    windows
}
""",
    ),
    (
        "a struct field named target_arch, serialised as JSON",
        """
pub struct Build {
    pub target_arch: String,
}

pub fn render(b: &Build) -> String {
    format!("{:?}", b.target_arch)
}
""",
    ),
    (
        "prose in a block comment describing a platform predicate",
        """
/*
 * This crate must not branch on the platform: no `cfg(target_os = "linux")`,
 * no `cfg(not(unix))`, no read of `env::consts::OS`. Stating the rule is not
 * breaking it.
 */
pub fn f() {}
""",
    ),
]


# ---------------------------------------------------------------------------
# The G9 diagnostic: the shared helper, and the gate script's use of it.
#
# The refusal diagnostic was written as
#
#     printf '%s' "$out" | grep -q "$refusal"
#
# and it never fired, despite the refusal string being present in the output it
# was searching. `grep -q` exits at its first match, which closes the pipe; the
# producer then takes SIGPIPE and dies with 141; and because the gates run
# under `set -o pipefail`, the PIPELINE's status is that 141 rather than grep's
# 0. The `if` was therefore false on a match and true on a miss -- the exact
# inverse of what it was written to do.
#
# The size of the output decided it, which is why it worked on small inputs and
# failed on the 486 KB the gate actually produces. These cases pin the
# behaviour on an output large enough to trigger it, in both directions.
# ---------------------------------------------------------------------------

# The refusal string the G9 diagnostic searches for.
REFUSAL = "cannot establish the required sandbox guarantees"

# A large output with the refusal near the beginning, in the same shape as the
# real one: the match is early, so `grep -q` exits while the producer is still
# writing, and the producer takes SIGPIPE.
LARGE_OUTPUT_WITH_REFUSAL = (
    "    PASS [  0.001s] (   1/1000) some::suite::a_test\n"
    f"error: {REFUSAL} (missing: the requested sandbox guarantees)\n"
    + "".join(
        f"    PASS [  0.100s] ({n:5d}/1000) some::suite::another_test_{n:05d}\n"
        for n in range(2, 1000)
    )
)

# The same output with the refusal removed.
LARGE_OUTPUT_WITHOUT_REFUSAL = "".join(
    f"    PASS [  0.100s] ({n:5d}/1000) some::suite::another_test_{n:05d}\n"
    for n in range(1, 1000)
)

# The refusal at the very end, so `grep -q` has read everything before it exits
# and the producer has nothing left to write.
LATE_REFUSAL_OUTPUT = "".join(
    f"    PASS [  0.100s] ({n:5d}/1000) some::suite::another_test_{n:05d}\n"
    for n in range(1, 1000)
) + f"error: {REFUSAL} (missing: the requested sandbox guarantees)\n"

# The gate script's three former pipeline sites, and the helper calls that
# replaced them.
G9_PIPELINE_SITES = (
    (
        '      if gate_contains "$refusal" "$out"; then',
        '      if printf \'%s\' "$out" | grep -q "$refusal"; then',
    ),
    (
        "      if gate_matches 'verified=.* reduced=0 not-exercised=0 missing=0' \"$coverage_summary\"; then",
        "      if printf '%s' \"$coverage_summary\" | grep -q 'verified=.* reduced=0 not-exercised=0 missing=0'; then",
    ),
    (
        '        if ! gate_contains_line "$dep" "$allowed_lines"; then',
        '        if ! printf \'%s\\n\' $allowed_names | grep -qx -- "$dep"; then',
    ),
)


def run_transform(
    tmp: str, gate: str, rel: str, name: str, source: str, expect_fail: bool = True
) -> str | None:
    """Return a failure description, or None when the gate reached the expected verdict."""
    root = os.path.join(tmp, "xform")
    shutil.rmtree(root, ignore_errors=True)
    fx = Fixture(root)
    fx.write(rel, source)
    result = fx.gate(gate)
    rejected = result.returncode != 0
    if rejected == expect_fail:
        return None
    if expect_fail:
        return (
            f"{name}\n     an ordinary refactor of a real violation turned it into a "
            f"PASS, so the gate enforces a spelling rather than a rule.\n"
            f"{result.stdout}\n{result.stderr}"
        )
    return (
        f"{name}\n     legitimate code was REJECTED. A gate that flags this is a gate "
        f"people disable, which is how the original bypasses existed.\n"
        f"{result.stdout}\n{result.stderr}"
    )


# ---------------------------------------------------------------------------
# G4: the unsafe-code gate.
#
# The gate is about the *keyword*. A string literal or a comment that happens
# to contain the word is prose, and the previous shell `grep` over raw text
# flagged it as unsafe code. These cases pin both halves of the rule: prose is
# not a violation, and a real declaration outside the platform crates is.
# ---------------------------------------------------------------------------

G4_CASES: list[tuple[str, str, str, bool]] = [
    # ---- must fail ---------------------------------------------------------------
    ("G4: an unsafe block outside the platform crates", "G4", "crates/orxnud-task/src/a.rs", True),
    ("G4: an unsafe fn outside the platform crates", "G4", "crates/orxnud-task/src/a.rs", True),
    ("G4: an unsafe impl outside the platform crates", "G4", "crates/orxnud-task/src/a.rs", True),
    # ---- must pass ---------------------------------------------------------------
    ("G4: a string literal containing the word unsafe is prose", "G4", "crates/orxnud-task/src/a.rs", False),
    ("G4: a comment containing the word unsafe is prose", "G4", "crates/orxnud-task/src/a.rs", False),
    ("G4: the unsafe_code attribute is not the keyword", "G4", "crates/orxnud-task/src/a.rs", False),
    ("G4: an unsafe block inside a platform crate is allowed", "G4", "crates/orxnud-platform-foo/src/a.rs", False),
]

G4_SOURCES: dict[str, str] = {
    "G4: an unsafe block outside the platform crates": """
fn production() {
    let _ = unsafe { std::ptr::null::<u8>() };
}
""",
    "G4: an unsafe fn outside the platform crates": """
unsafe fn danger() -> u8 {
    0
}
""",
    "G4: an unsafe impl outside the platform crates": """
struct Thing;

unsafe impl Thing {
    fn danger(&self) -> u8 {
        0
    }
}
""",
    "G4: a string literal containing the word unsafe is prose": """
fn production() {
    let message = "the configured destination cannot be displayed safely";
    let reason = "destination withheld (unsafe to display)";
    println!("{message} {reason}");
}
""",
    "G4: a comment containing the word unsafe is prose": """
// An unsafe destination is withheld whole, and an unsafe model label with it.
fn production() {}
""",
    "G4: the unsafe_code attribute is not the keyword": """
#![forbid(unsafe_code)]

fn production() {}
""",
    "G4: an unsafe block inside a platform crate is allowed": """
fn production() {
    let _ = unsafe { std::ptr::null::<u8>() };
}
""",
}


def run_g4_case(tmp: str, name: str, gate: str, rel: str, expect_fail: bool) -> tuple[bool, str]:
    """Run the G4 gate against a minimal tree holding one fixture file.

    A minimal tree on purpose: G4 is about the keyword in one file, and the
    authority fixtures the other gates need would only add text that is not
    under test.
    """
    root = os.path.join(tmp, "g4case")
    shutil.rmtree(root, ignore_errors=True)
    path = os.path.join(root, rel)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(G4_SOURCES[name])
    env = dict(os.environ, ORXNUD_GATE_ROOT=root)
    result = subprocess.run(
        ["bash", GATE, gate],
        capture_output=True,
        text=True,
        env=env,
        cwd=REPO,
        check=False,
    )
    rejected = result.returncode != 0
    if rejected == expect_fail:
        return True, ""
    return (
        False,
        f"{name}\n     expected the gate to "
        f"{'REJECT' if expect_fail else 'ACCEPT'}, and it "
        f"{'rejected' if rejected else 'accepted'}\n"
        f"     gate output:\n{result.stdout}\n{result.stderr}",
    )


def coverage_expected() -> dict[str, str]:
    """The checker's own expected set, so the fixture cannot drift from the gate."""
    import importlib.util

    spec = importlib.util.spec_from_file_location("orxnud_test_coverage", COVERAGE)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module.EXPECTED


def write_coverage(path: str, run: str, *, reduced: str | None = None, omit: str | None = None) -> None:
    expected = coverage_expected()
    with open(path, "w", encoding="utf-8") as fh:
        for test in expected:
            if test == omit:
                continue
            record = {"run": run, "test": test, "outcome": "verified"}
            if test == reduced:
                record = {
                    "run": run,
                    "test": test,
                    "outcome": "reduced",
                    "reason": "fixture: required capability unavailable",
                }
            fh.write(json.dumps(record) + "\n")


def run_coverage_case(tmp: str, name: str, *, expect_ok: bool, args: list[str], output: str | None = None) -> tuple[bool, str]:
    result = subprocess.run(
        [sys.executable, COVERAGE] + args,
        capture_output=True,
        text=True,
        cwd=REPO,
        check=False,
    )
    ok = (result.returncode == 0) == expect_ok
    if output is not None and output not in result.stdout:
        ok = False
    if ok:
        return True, ""
    return (
        False,
        f"{name}\n     expected checker to "
        f"{'ACCEPT' if expect_ok else 'REJECT'}, got exit {result.returncode}\n"
        f"     stdout:\n{result.stdout}\n     stderr:\n{result.stderr}",
    )


def run_gate_lib_case(
    tmp: str, name: str, *, text: str, expect_found: bool
) -> tuple[bool, str]:
    """Run the shared helper against a text and report whether it found the pattern.

    The helper is the SAME implementation the gates call, loaded from
    `scripts/gate_lib.sh` rather than reimplemented here: a self-test of a copy
    proves only that the copy agrees with itself.
    """
    lib = os.path.join(REPO, "scripts", "gate_lib.sh")
    script = os.path.join(tmp, "helper-case.sh")
    with open(script, "w", encoding="utf-8") as fh:
        fh.write(
            'set -euo pipefail\n'
            f'source "{lib}"\n'
            'text=$(cat "$1")\n'
            'if gate_contains "$2" "$text"; then echo FOUND; else echo MISSING; fi\n'
        )
    with open(os.path.join(tmp, "input.txt"), "w", encoding="utf-8") as fh:
        fh.write(text)
    result = subprocess.run(
        ["bash", script, os.path.join(tmp, "input.txt"), REFUSAL],
        capture_output=True,
        text=True,
        check=False,
    )
    found = "FOUND" in result.stdout
    if found == expect_found:
        return True, ""
    return (
        False,
        f"{name}\n     the shared helper "
        f"{'found' if found else 'did not find'} the refusal string, "
        f"but the case expected the opposite.\n"
        f"     stdout:\n{result.stdout}\n     stderr:\n{result.stderr}",
    )


def run_gate_integration_case(
    tmp: str, name: str, *, mutate: str | None, expect_ok: bool
) -> tuple[bool, str]:
    """Run the gate-integration check over a fixture gate script.

    `mutate` is a substitution applied to a copy of the real gate script, so the
    case exercises the REAL check against a fixture that differs from the tree in
    exactly one way.
    """
    root = os.path.join(tmp, "integration")
    shutil.rmtree(root, ignore_errors=True)
    os.makedirs(os.path.join(root, "scripts"), exist_ok=True)
    with open(os.path.join(REPO, "scripts", "gate_lib.sh"), encoding="utf-8") as fh:
        lib = fh.read()
    with open(os.path.join(REPO, "scripts", "ci-gates.sh"), encoding="utf-8") as fh:
        gate = fh.read()
    if mutate is not None:
        old, new = mutate
        if old not in gate:
            return (
                False,
                f"{name}\n     the mutation did not apply: {old!r} is not in the gate script",
            )
        gate = gate.replace(old, new)
    with open(os.path.join(root, "scripts", "gate_lib.sh"), "w", encoding="utf-8") as fh:
        fh.write(lib)
    with open(os.path.join(root, "scripts", "ci-gates.sh"), "w", encoding="utf-8") as fh:
        fh.write(gate)
    result = subprocess.run(
        [sys.executable, os.path.join(REPO, "scripts", "check-gate-integration.py"), root],
        capture_output=True,
        text=True,
        check=False,
    )
    ok = (result.returncode == 0) == expect_ok
    if ok:
        return True, ""
    return (
        False,
        f"{name}\n     the integration check was expected to "
        f"{'ACCEPT' if expect_ok else 'REJECT'} the fixture, but exited "
        f"{result.returncode}\n     stdout:\n{result.stdout}\n     stderr:\n{result.stderr}",
    )


# --------------------------------------------------------------------------
# G11: a FINDING must be told apart from an EXECUTION FAILURE
# --------------------------------------------------------------------------
#
# `cargo audit` uses exit 1 for BOTH "an advisory was found" and "the audit could
# not run" -- a broken or unreachable advisory database lands on 1, not on 2 -- and
# exit 2 for a lockfile that could not be read. The discriminator is therefore not
# the exit code but whether a JSON report came back on stdout.
#
# A gate that reports every non-zero exit as "an advisory" hides the diagnostic
# that says what actually went wrong. These cases drive the REAL G11 with a fake
# `cargo audit`, because the behaviour under test is the gate's, not cargo-audit's.

G11_CLEAN_REPORT = json.dumps(
    {"vulnerabilities": {"list": []}, "warnings": {}}
)

# A valid report carrying three warning-class findings, of two kinds.
#
# The two kinds are shaped differently, because cargo-audit 0.22.2 reports them
# differently: an advisory-bearing warning names an advisory, and a yanked
# finding names no advisory at all -- the crate itself is the finding. The
# yanked entry below is the shape the tool actually emits, measured on a tree
# that carries a yanked version. An earlier version of this fixture gave the
# yanked entry an advisory id, which cargo-audit never does, and the parser was
# built to that fiction: the gate then rejected the real report and failed on
# the very tree it was written to report on.
G11_REPORT_WITH_THREE_WARNINGS = json.dumps(
    {
        "vulnerabilities": {"list": []},
        "warnings": {
            "unmaintained": [
                {"kind": "unmaintained", "advisory": {"id": "RUSTSEC-2026-0371"}},
                {"kind": "unmaintained", "advisory": {"id": "RUSTSEC-2026-0370"}},
            ],
            "yanked": [
                {
                    "kind": "yanked",
                    "package": {"name": "async-executor", "version": "1.14.0"},
                    "advisory": None,
                },
            ],
        },
    }
)

# The report this repository's own tree produces, as measured: three
# unmaintained transitive crates and one yanked crate, and no vulnerability.
G11_REPORT_WITH_FOUR_WARNINGS = json.dumps(
    {
        "vulnerabilities": {"list": []},
        "warnings": {
            "unmaintained": [
                {"kind": "unmaintained", "advisory": {"id": "RUSTSEC-2026-0371"}},
                {"kind": "unmaintained", "advisory": {"id": "RUSTSEC-2026-0370"}},
                {"kind": "unmaintained", "advisory": {"id": "RUSTSEC-2026-0372"}},
            ],
            "yanked": [
                {
                    "kind": "yanked",
                    "package": {"name": "async-executor", "version": "1.14.0"},
                    "advisory": None,
                },
            ],
        },
    }
)

G11_REPORT_WITH_VULN = json.dumps(
    {
        "vulnerabilities": {
            "list": [
                {
                    "advisory": {"id": "RUSTSEC-2020-0071"},
                    "package": {"name": "time"},
                    "versions": {"patched": [">=0.2.23"]},
                }
            ]
        },
        "warnings": {},
    }
)

# The executables the gate is allowed to find when a case simulates a host with
# no cargo-audit.
#
# The PATH for that case is a CONTROLLED WHITELIST of symlinks, not the system's
# directories: a host with cargo-audit installed in /usr/bin would otherwise still
# find it, and the case would fail for an environmental reason instead of testing
# what it exists to test. cargo-audit is deliberately not on this list.
G11_TOOL_WHITELIST = (
    "bash", "sh", "python3", "rustc", "mktemp", "cat", "rm", "sed", "grep", "awk",
    "cut", "tr", "sort", "uniq", "wc", "head", "tail", "env", "dirname", "basename",
    "ls", "cp", "mkdir", "chmod", "expr", "find",
)

# The fake cargo. The report and the diagnostic live in their own files so that
# neither the shell nor the Python has to quote them.
G11_FAKE_CARGO = """#!/bin/sh
if [ "$1" = "audit" ]; then
  [ -f "{dir}/stdout" ] && cat "{dir}/stdout"
  [ -f "{dir}/stderr" ] && cat "{dir}/stderr" >&2
  exit {rc}
fi
exec "{cargo}" "$@"
"""

G11_CASES: list[dict[str, object]] = [
    {
        "name": "G11: an advisory is reported by its id",
        "rc": 1,
        "stdout": G11_REPORT_WITH_VULN,
        "stderr": "",
        "expect_fail": True,
        "expect_contains": "RUSTSEC-2020-0071",
        "expect_absent": "could not complete",
    },
    {
        "name": "G11: an unreachable advisory database is an execution failure, not a finding",
        "rc": 1,
        "stdout": "",
        "stderr": "error: couldn't fetch advisory database: I/O operation failed\n",
        "expect_fail": True,
        "expect_contains": "could not complete",
        "expect_absent": "reported an advisory",
    },
    {
        "name": "G11: an unreadable lockfile is an execution failure, not a finding",
        "rc": 2,
        "stdout": "",
        "stderr": "error: not found: Couldn't load Cargo.lock\n",
        "expect_fail": True,
        "expect_contains": "could not complete",
        "expect_absent": "reported an advisory",
    },
    {
        "name": "G11: the diagnostic is shown rather than swallowed",
        "rc": 2,
        "stdout": "",
        "stderr": "error: not found: Couldn't load Cargo.lock\nCaused by:\n  -> I/O operation failed\n",
        "expect_fail": True,
        "expect_contains": "Couldn't load Cargo.lock",
        "expect_absent": "reported an advisory",
    },
    {
        "name": "G11: a clean audit passes",
        "rc": 0,
        "stdout": G11_CLEAN_REPORT,
        "stderr": "",
        "expect_fail": False,
        "expect_contains": "no known vulnerability",
        "expect_absent": "",
    },
    {
        # A zero exit code must not turn an unreadable report into a clean result.
        "name": "G11: a malformed report at exit 0 fails closed, not clean",
        "rc": 0,
        "stdout": "{not json at all",
        "stderr": "",
        "expect_fail": True,
        "expect_contains": "could not be read",
        "expect_absent": "no known vulnerability",
    },
    {
        "name": "G11: an empty report at exit 0 fails closed, not clean",
        "rc": 0,
        "stdout": "",
        "stderr": "",
        "expect_fail": True,
        "expect_contains": "could not be read",
        "expect_absent": "no known vulnerability",
    },
    {
        # The shape is checked, not assumed: a report that parses but does not
        # carry the fields this gate reads would otherwise read as "no
        # vulnerabilities" and "no warnings" -- a green gate that measured nothing.
        "name": "G11: a report of the wrong shape fails closed, not clean",
        "rc": 0,
        "stdout": '{"vulnerabilities": "none", "warnings": {}}',
        "stderr": "",
        "expect_fail": True,
        "expect_contains": "could not be read",
        "expect_absent": "no known vulnerability",
    },
    {
        "name": "G11: a report whose warnings are not a mapping fails closed",
        "rc": 0,
        "stdout": '{"vulnerabilities": {"list": []}, "warnings": 3}',
        "stderr": "",
        "expect_fail": True,
        "expect_contains": "could not be read",
        "expect_absent": "no known vulnerability",
    },
    # The nested data, not only the top-level types. Each of these would
    # otherwise turn into a plausible count and a report that read as clean.
    {
        "name": "G11: a finding that is not an object fails closed",
        "rc": 0,
        "stdout": '{"vulnerabilities": {"list": ["RUSTSEC-2020-0071"]}, "warnings": {}}',
        "stderr": "",
        "expect_fail": True,
        "expect_contains": "could not be read",
        "expect_absent": "no known vulnerability",
    },
    {
        "name": "G11: a finding whose advisory is not an object fails closed",
        "rc": 0,
        "stdout": '{"vulnerabilities": {"list": [{"advisory": "RUSTSEC-2020-0071"}]}, "warnings": {}}',
        "stderr": "",
        "expect_fail": True,
        "expect_contains": "could not be read",
        "expect_absent": "no known vulnerability",
    },
    {
        "name": "G11: a finding whose advisory id is not a string fails closed",
        "rc": 0,
        "stdout": '{"vulnerabilities": {"list": [{"advisory": {"id": 71}}]}, "warnings": {}}',
        "stderr": "",
        "expect_fail": True,
        "expect_contains": "could not be read",
        "expect_absent": "no known vulnerability",
    },
    {
        "name": "G11: a finding whose advisory id is empty fails closed",
        "rc": 0,
        "stdout": '{"vulnerabilities": {"list": [{"advisory": {"id": ""}}]}, "warnings": {}}',
        "stderr": "",
        "expect_fail": True,
        "expect_contains": "could not be read",
        "expect_absent": "no known vulnerability",
    },
    {
        "name": "G11: a warning kind that is not a list fails closed",
        "rc": 0,
        "stdout": '{"vulnerabilities": {"list": []}, "warnings": {"unmaintained": {"id": "RUSTSEC-2026-0371"}}}',
        "stderr": "",
        "expect_fail": True,
        "expect_contains": "could not be read",
        "expect_absent": "no known vulnerability",
    },
    {
        "name": "G11: a warning entry that is not an object fails closed",
        "rc": 0,
        "stdout": '{"vulnerabilities": {"list": []}, "warnings": {"unmaintained": ["RUSTSEC-2026-0371"]}}',
        "stderr": "",
        "expect_fail": True,
        "expect_contains": "could not be read",
        "expect_absent": "no known vulnerability",
    },
    {
        "name": "G11: a warning entry without an advisory id fails closed",
        "rc": 0,
        "stdout": '{"vulnerabilities": {"list": []}, "warnings": {"unmaintained": [{"kind": "unmaintained"}]}}',
        "stderr": "",
        "expect_fail": True,
        "expect_contains": "could not be read",
        "expect_absent": "no known vulnerability",
    },
    {
        # A report that CONTAINS vulnerabilities must fail the gate whatever the
        # process exit status. The real cargo-audit exits 1 when it finds
        # vulnerabilities, so exit 0 with findings does not arise from it -- but a
        # gate that reads its own report must not depend on that, and the
        # register's claim is unconditional.
        "name": "G11: a valid report with vulnerabilities fails even at exit 0",
        "rc": 0,
        "stdout": G11_REPORT_WITH_VULN,
        "stderr": "",
        "expect_fail": True,
        "expect_contains": "RUSTSEC-2020-0071",
        "expect_absent": "no known vulnerability",
    },
    {
        # The warning-count path, deterministically. The live audit measures three
        # warning-class findings on this tree, but a live measurement is not a
        # regression test: the count must be pinned by a case whose input says
        # exactly what it contains.
        "name": "G11: three valid warning-class findings are counted and reported",
        "rc": 0,
        "stdout": G11_REPORT_WITH_THREE_WARNINGS,
        "stderr": "",
        "expect_fail": False,
        "expect_contains": "3 warning-class finding(s)",
        "expect_absent": "",
    },
    {
        # A yanked finding names no advisory, because the crate is the finding.
        # It is counted like any other warning-class finding.
        "name": "G11: a yanked finding that names no advisory is counted, not rejected",
        "rc": 0,
        "stdout": json.dumps(
            {
                "vulnerabilities": {"list": []},
                "warnings": {
                    "yanked": [
                        {
                            "kind": "yanked",
                            "package": {"name": "async-executor", "version": "1.14.0"},
                            "advisory": None,
                        },
                    ],
                },
            }
        ),
        "stderr": "",
        "expect_fail": False,
        "expect_contains": "1 warning-class finding(s)",
        "expect_absent": "could not be read",
    },
    {
        # The report this tree actually produces, as measured. This is the case
        # that the first version of the parser failed: it required an advisory id
        # of every warning entry, and a yanked finding has none, so the gate
        # called a readable report unreadable and failed on the tree it was
        # written to report on.
        "name": "G11: the measured report of this tree is counted, not rejected",
        "rc": 0,
        "stdout": G11_REPORT_WITH_FOUR_WARNINGS,
        "stderr": "",
        "expect_fail": False,
        "expect_contains": "4 warning-class finding(s)",
        "expect_absent": "could not be read",
    },
    {
        # The other direction: a yanked finding that does not name the crate
        # cannot be reported, so it fails closed rather than being counted.
        "name": "G11: a yanked finding that does not name the crate fails closed",
        "rc": 0,
        "stdout": (
            '{"vulnerabilities": {"list": []}, "warnings": {"yanked": '
            '[{"kind": "yanked", "advisory": null}]}}'
        ),
        "stderr": "",
        "expect_fail": True,
        "expect_contains": "could not be read",
        "expect_absent": "no known vulnerability",
    },
    {
        # And the no-advisory shape is accepted for a yanked finding only: an
        # advisory-bearing kind that names a package but no advisory is still a
        # malformed entry, and fails closed.
        "name": "G11: an advisory-bearing kind without an advisory fails closed",
        "rc": 0,
        "stdout": (
            '{"vulnerabilities": {"list": []}, "warnings": {"unmaintained": '
            '[{"kind": "unmaintained", "package": {"name": "zbus_names", '
            '"version": "4.3.4"}, "advisory": null}]}}'
        ),
        "stderr": "",
        "expect_fail": True,
        "expect_contains": "could not be read",
        "expect_absent": "no known vulnerability",
    },
    {
        # An entry filed under a kind it does not claim is a malformed report:
        # the section says one kind of finding and the entry says another.
        "name": "G11: a finding filed under a kind it does not claim fails closed",
        "rc": 0,
        "stdout": (
            '{"vulnerabilities": {"list": []}, "warnings": {"yanked": '
            '[{"kind": "unmaintained", "package": {"name": "zbus_names", '
            '"version": "4.3.4"}, "advisory": null}]}}'
        ),
        "stderr": "",
        "expect_fail": True,
        "expect_contains": "could not be read",
        "expect_absent": "no known vulnerability",
    },
    {
        # A yanked finding that does not name the VERSION it found cannot be
        # reported either.
        "name": "G11: a yanked finding that does not name a version fails closed",
        "rc": 0,
        "stdout": (
            '{"vulnerabilities": {"list": []}, "warnings": {"yanked": '
            '[{"kind": "yanked", "package": {"name": "async-executor"}, '
            '"advisory": null}]}}'
        ),
        "stderr": "",
        "expect_fail": True,
        "expect_contains": "could not be read",
        "expect_absent": "no known vulnerability",
    },
    {
        # A yanked finding carries NO advisory -- the crate is the finding. One
        # that carries an advisory id anyway is not the shape a yanked finding
        # has, and it must not satisfy the ADVISORY rule by accident: the kind is
        # branched on first, so a yanked entry is held to the yanked shape --
        # no advisory, and the package named.
        "name": "G11: a yanked finding that carries an unexpected advisory id fails closed",
        "rc": 0,
        "stdout": (
            '{"vulnerabilities": {"list": []}, "warnings": {"yanked": '
            '[{"kind": "yanked", "advisory": {"id": "RUSTSEC-2026-0380"}}]}}'
        ),
        "stderr": "",
        "expect_fail": True,
        "expect_contains": "could not be read",
        "expect_absent": "no known vulnerability",
    },
    {
        # The same, with the package named as well: naming the crate does not
        # make an advisory on a yanked finding acceptable.
        "name": "G11: a yanked finding that carries both an advisory and a package fails closed",
        "rc": 0,
        "stdout": (
            '{"vulnerabilities": {"list": []}, "warnings": {"yanked": '
            '[{"kind": "yanked", "package": {"name": "async-executor", '
            '"version": "1.14.0"}, "advisory": {"id": "RUSTSEC-2026-0380"}}]}}'
        ),
        "stderr": "",
        "expect_fail": True,
        "expect_contains": "could not be read",
        "expect_absent": "no known vulnerability",
    },
    {
        # The skip path itself is pinned, so that "the gate skipped the audit" is
        # a known and identifiable outcome rather than something a case can
        # stumble into.
        "name": "G11: a host without cargo-audit is reported as not installed",
        "rc": 0,
        "stdout": G11_CLEAN_REPORT,
        "stderr": "",
        "hide_cargo_audit": True,
        "allow_skip": True,
        "expect_fail": False,
        "expect_contains": "cargo-audit not installed",
        "expect_absent": "",
    },
    {
        # The strict-mode counterpart. On a hosted runner the gate is strict, so
        # a missing cargo-audit is a FAILURE with a different message, and it
        # must be recognised as "the audit did not run" just as the developer-mode
        # skip is.
        "name": "G11: a host without cargo-audit fails in strict mode",
        "rc": 0,
        "stdout": G11_CLEAN_REPORT,
        "stderr": "",
        "hide_cargo_audit": True,
        "allow_skip": True,
        "strict": True,
        "expect_fail": True,
        "expect_contains": "cargo-audit is not installed",
        "expect_absent": "",
    },
    {
        # A report whose findings ARE present but cannot be read in full says so,
        # rather than pretending nothing was found.
        "name": "G11: a finding that cannot be read in full is reported as a finding",
        "rc": 0,
        "stdout": '{"vulnerabilities": {"list": [{"advisory": {"id": ""}}]}, "warnings": {}}',
        "stderr": "",
        "expect_fail": True,
        "expect_contains": "reported an advisory that could not be read in full",
        "expect_absent": "no known vulnerability",
    },
]


def run_g11_case(tmp: str, case: dict[str, object]) -> tuple[bool, str]:
    """Drive the real G11 with a fake `cargo audit` and check what it reported."""
    name = str(case["name"])
    root = os.path.join(tmp, "g11case")
    shutil.rmtree(root, ignore_errors=True)
    bindir = os.path.join(root, "bin")
    os.makedirs(bindir, exist_ok=True)

    with open(os.path.join(root, "stdout"), "w", encoding="utf-8") as fh:
        fh.write(str(case["stdout"]))
    with open(os.path.join(root, "stderr"), "w", encoding="utf-8") as fh:
        fh.write(str(case["stderr"]))

    real_cargo = shutil.which("cargo") or "cargo"
    fake = os.path.join(bindir, "cargo")
    with open(fake, "w", encoding="utf-8") as fh:
        fh.write(
            G11_FAKE_CARGO.format(dir=root, rc=int(case["rc"]), cargo=real_cargo)
        )
    os.chmod(fake, 0o755)

    env = dict(os.environ)
    if not bool(case.get("hide_cargo_audit", False)):
        # `have cargo-audit` must succeed, so the binary has to exist. The stub is
        # load-bearing on a host that has no cargo-audit -- which is exactly the
        # host where the gate would otherwise SKIP and every case that expects a
        # failure would pass for the wrong reason.
        stub = os.path.join(bindir, "cargo-audit")
        with open(stub, "w", encoding="utf-8") as fh:
            fh.write("#!/bin/sh\nexit 0\n")
        os.chmod(stub, 0o755)
        env["PATH"] = bindir + os.pathsep + env.get("PATH", "")
    else:
        # The audit must NOT be reachable. The PATH is a controlled WHITELIST of
        # symlinks plus the directory holding the fake cargo -- not the system's
        # directories, which on a host with cargo-audit installed under /usr/bin
        # would still find it, and the case would then fail for an environmental
        # reason rather than testing what it exists to test.
        toolbin = os.path.join(root, "tools")
        os.makedirs(toolbin, exist_ok=True)
        for tool in G11_TOOL_WHITELIST:
            found = shutil.which(tool)
            if found is None:
                continue
            link = os.path.join(toolbin, tool)
            if not os.path.exists(link):
                os.symlink(found, link)
        env["PATH"] = toolbin + os.pathsep + bindir
        if bool(case.get("strict", False)):
            # Strict, so the gate FAILS rather than skipping. This is the hosted
            # runner's mode, and it is a different message.
            env["CI"] = "1"
            env["ORXNUD_STRICT"] = "1"
        else:
            # Not strict, so the gate skips.
            env.pop("CI", None)
            env["ORXNUD_STRICT"] = ""
    result = subprocess.run(
        ["bash", GATE, "G11"],
        capture_output=True,
        text=True,
        env=env,
        cwd=REPO,
        check=False,
    )
    output = result.stdout + result.stderr

    problems: list[str] = []
    # The gate must have RUN the audit, not skipped it. `have cargo-audit` fails
    # when the binary is absent, and on a CI host `is_strict` is then true, so the
    # gate would FAIL with "cargo-audit is not installed" -- and every case that
    # expects a failure would pass for the wrong reason. The skip message must
    # never appear.
    # TWO different messages say the audit did not run, and they must both be
    # recognised: the developer-mode skip says "cargo-audit not installed", and
    # the strict-mode failure says "cargo-audit IS not installed". Matching only
    # one of them would let a skip pass unnoticed in the other mode.
    audit_absent = (
        "cargo-audit not installed" in output or "cargo-audit is not installed" in output
    )
    if audit_absent and not bool(case.get("allow_skip", False)):
        problems.append(
            "the gate did not run the audit (cargo-audit is not installed), so this "
            "case would prove nothing"
        )
    rejected = result.returncode != 0
    if rejected != bool(case["expect_fail"]):
        problems.append(
            f"expected the gate to "
            f"{'REJECT' if case['expect_fail'] else 'ACCEPT'}, and it "
            f"{'rejected' if rejected else 'accepted'}"
        )
    want = str(case["expect_contains"])
    if want and want not in output:
        problems.append(f"the output did not mention {want!r}")
    absent = str(case["expect_absent"])
    if absent and absent in output:
        problems.append(f"the output wrongly mentioned {absent!r}")
    if problems:
        return False, f"{name}\n     " + "\n     ".join(problems) + f"\n     gate output:\n{output}"
    return True, ""


def run_g10_case(tmp: str, name: str, token: str, expect_fail: bool) -> tuple[bool, str]:
    """Drive the real G10 over a temporary git repository with a synthetic token."""
    root = os.path.join(tmp, "g10-" + name.replace(" ", "-"))
    shutil.rmtree(root, ignore_errors=True)
    os.makedirs(root, exist_ok=True)
    subprocess.run(["git", "init", "-q", root], check=True)
    with open(os.path.join(root, "cred.txt"), "w", encoding="utf-8") as fh:
        fh.write(token + "\n")
    subprocess.run(["git", "-C", root, "add", "cred.txt"], check=True)
    env = dict(os.environ, ORXNUD_GATE_ROOT=root)
    result = subprocess.run(
        ["bash", GATE, "G10"],
        capture_output=True,
        text=True,
        env=env,
        cwd=root,
        check=False,
    )
    rejected = result.returncode != 0
    rendered = result.stdout + result.stderr
    leaked = token in rendered
    detail = (
        f"{name}: expected the gate to "
        f"{'REJECT' if expect_fail else 'ACCEPT'}, got "
        f"{'REJECT' if rejected else 'ACCEPT'}"
        + ("; the gate echoed the synthetic token" if leaked else "")
    )
    return rejected == expect_fail and not leaked, detail


def main() -> int:
    failures: list[str] = []
    total = 0

    with tempfile.TemporaryDirectory(prefix="orxnud-gate-selftest-") as tmp:
        # The G9 diagnostic: the shared helper's behaviour on an output large
        # enough to trigger the SIGPIPE that used to swallow it, in both
        # directions, plus the gate script's use of it.
        diagnostic_cases = [
            (
                "diagnostic: the refusal is found in a large output",
                LARGE_OUTPUT_WITH_REFUSAL,
                True,
            ),
            (
                "diagnostic: a large output without the refusal is not a match",
                LARGE_OUTPUT_WITHOUT_REFUSAL,
                False,
            ),
            (
                "diagnostic: the refusal is found when it comes last",
                LATE_REFUSAL_OUTPUT,
                True,
            ),
        ]
        for name, text, expect_found in diagnostic_cases:
            total += 1
            ok, detail = run_gate_lib_case(
                tmp, name, text=text, expect_found=expect_found
            )
            if ok:
                print(f"  ok    {name}")
            else:
                print(f"  FAIL  {name}")
                failures.append(detail)

        # The gate script must use the shared helper at every former pipeline
        # site, and must not have the pipeline back. A helper-only self-test
        # would pass with the gate reverted to the pipeline form, because the
        # helper would still be correct -- the gate would just not be using it.
        integration_cases: list[tuple[str, str | None, bool]] = [
            (
                "integration: the gates use the shared helper",
                None,
                True,
            ),
        ]
        for index, (current, pipeline) in enumerate(G9_PIPELINE_SITES, start=1):
            integration_cases.append(
                (
                    f"integration: the G9 pipeline at site {index} is rejected",
                    (current, pipeline),
                    False,
                )
            )
        integration_cases.append(
            (
                "integration: a gate script that does not source the helper is rejected",
                (
                    'source "$REPO_ROOT/scripts/gate_lib.sh"',
                    "",
                ),
                False,
            )
        )
        for name, mutate, expect_ok in integration_cases:
            total += 1
            ok, detail = run_gate_integration_case(
                tmp, name, mutate=mutate, expect_ok=expect_ok
            )
            if ok:
                print(f"  ok    {name}")
            else:
                print(f"  FAIL  {name}")
                failures.append(detail)

        # G11: the advisory gate must tell a FINDING from an EXECUTION FAILURE, and
        # must show the diagnostic either way.
        for case in G11_CASES:
            total += 1
            ok, detail = run_g11_case(tmp, case)
            if ok:
                print(f"  ok    {case['name']}")
            else:
                print(f"  FAIL  {case['name']}")
                failures.append(detail)

        for name, gate, rel, expect_fail in G2D_CASES + G2D_ANY_TEST_CASES + G3_CASES:
            total += 1
            ok, detail = run_case(tmp, name, gate, rel, expect_fail, source_for(name))
            if ok:
                print(f"  ok    {name}")
            else:
                print(f"  FAIL  {name}")
                failures.append(detail)

        # G16: the migration-path gate must reject production calls to the unprotected
        # entry point, accept the safe path and the test-only fixtures, and reject drift
        # in the surface it reads.
        for name, gate, rel, expect_fail in G16_CASES + G17_CASES:
            total += 1
            runner = run_g16_case if gate == "G16" else run_g17_case
            ok, detail = runner(tmp, name, gate, rel, expect_fail)
            if ok:
                print(f"  ok    {name}")
            else:
                print(f"  FAIL  {name}")
                failures.append(detail)

        # G4: the unsafe-code gate must reject a real declaration outside the
        # platform crates, accept prose that merely contains the word, and accept
        # the keyword inside a platform crate.
        for name, gate, rel, expect_fail in G4_CASES:
            total += 1
            ok, detail = run_g4_case(tmp, name, gate, rel, expect_fail)
            if ok:
                print(f"  ok    {name}")
            else:
                print(f"  FAIL  {name}")
                failures.append(detail)

        # G15: the rustdoc gate must accept clean documentation and reject broken
        # documentation. Run against a real cargo workspace, because the behaviour
        # under test belongs to rustdoc rather than to a text substitution.
        for name, expect_fail, lib in DOC_CASES:
            total += 1
            ok, detail = run_doc_case(tmp, name, expect_fail, lib)
            if ok:
                print(f"  ok    {name}")
            else:
                print(f"  FAIL  {name}")
                failures.append(detail)

        # TEST-001 coverage: the checker and scanner must reject false green and accept
        # an honest reduced-coverage run. These invoke the same CLI G9 uses.
        coverage_run = "selftest-run"
        coverage_all = os.path.join(tmp, "coverage-all.jsonl")
        write_coverage(coverage_all, coverage_run)
        coverage_missing = os.path.join(tmp, "coverage-missing.jsonl")
        first = next(iter(coverage_expected()))
        write_coverage(coverage_missing, coverage_run, omit=first)
        coverage_reduced = os.path.join(tmp, "coverage-reduced.jsonl")
        write_coverage(coverage_reduced, coverage_run, reduced=first)

        # Producer-independent fixtures for the parser's fail-closed cases. These are
        # deliberately separate from the real-harness provenance regression in
        # scripts/test-coverage-provenance.sh.
        covered_enforced = (
            "orxnud-capability::suites::governed_path::"
            "a_required_memory_ceiling_is_enforced_by_the_kernel_not_merely_written"
        )
        coverage_wrong_run = os.path.join(tmp, "coverage-wrong-run.jsonl")
        write_coverage(coverage_wrong_run, "another-run")
        coverage_missing_enforced = os.path.join(tmp, "coverage-missing-enforced.jsonl")
        write_coverage(coverage_missing_enforced, coverage_run, omit=covered_enforced)
        coverage_duplicate = os.path.join(tmp, "coverage-duplicate.jsonl")
        write_coverage(coverage_duplicate, coverage_run)
        with open(coverage_duplicate, "a", encoding="utf-8") as fh:
            fh.write(json.dumps({"run": coverage_run, "test": first, "outcome": "verified"}) + "\n")
        coverage_unknown = os.path.join(tmp, "coverage-unknown.jsonl")
        write_coverage(coverage_unknown, coverage_run)
        with open(coverage_unknown, "a", encoding="utf-8") as fh:
            fh.write(
                json.dumps(
                    {"run": coverage_run, "test": "unknown::test", "outcome": "verified"}
                )
                + "\n"
            )
        coverage_malformed = os.path.join(tmp, "coverage-malformed.jsonl")
        write_coverage(coverage_malformed, coverage_run)
        with open(coverage_malformed, "a", encoding="utf-8") as fh:
            fh.write("{not-json\n")
        first_suite = coverage_expected()[first]

        early = os.path.join(tmp, "early.rs")
        with open(early, "w", encoding="utf-8") as fh:
            fh.write(
                "#[test]\n"
                "fn an_approved_write_reaches_the_sandbox_and_verifies_from_the_filesystem() {\n"
                "    return;\n"
                "}\n"
            )
        tautology = os.path.join(tmp, "tautology.rs")
        with open(tautology, "w", encoding="utf-8") as fh:
            fh.write(
                "#[test]\n"
                "fn the_cgroup_probe_reports_something_either_way() {\n"
                "    assert!(a.can_create || !a.can_create);\n"
                "}\n"
            )

        coverage_cases = [
            (
                "coverage: an early successful return is not fully verified",
                False,
                ["scan", "--file", early],
                None,
            ),
            (
                "coverage: a tautology-shaped assertion is not evidence",
                False,
                ["scan", "--file", tautology],
                None,
            ),
            (
                "coverage: a missing expected record is not complete",
                False,
                ["check", "--artifact", coverage_missing, "--run", coverage_run],
                None,
            ),
            (
                "coverage: a duplicate record fails closed",
                False,
                ["check", "--artifact", coverage_duplicate, "--run", coverage_run],
                None,
            ),
            (
                "coverage: an unknown test cannot satisfy an expected path",
                False,
                ["check", "--artifact", coverage_unknown, "--run", coverage_run],
                None,
            ),
            (
                "coverage: malformed JSON fails closed",
                False,
                ["check", "--artifact", coverage_malformed, "--run", coverage_run],
                None,
            ),
            (
                "coverage: a record from another run is not credited",
                False,
                ["check", "--artifact", coverage_wrong_run, "--run", coverage_run],
                None,
            ),
            (
                "coverage: the payload record does not stand in for the enforced path",
                False,
                [
                    "check",
                    "--artifact",
                    coverage_missing_enforced,
                    "--run",
                    coverage_run,
                    "--suite",
                    "orxnud-capability::suites::governed_path",
                ],
                f"MISSING       {covered_enforced}",
            ),
            (
                "coverage: an excluded suite is reported as not exercised",
                True,
                [
                    "check",
                    "--artifact",
                    coverage_missing,
                    "--run",
                    coverage_run,
                    "--excluded-suite",
                    first_suite,
                ],
                "not exercised",
            ),
            (
                "coverage: a real test failure cannot be downgraded to reduced coverage",
                False,
                [
                    "check",
                    "--artifact",
                    coverage_all,
                    "--run",
                    coverage_run,
                    "--run-status",
                    "1",
                ],
                None,
            ),
            (
                "coverage: an unsupported-host run reports reduced coverage honestly",
                True,
                ["check", "--artifact", coverage_reduced, "--run", coverage_run],
                "reduced coverage",
            ),
            (
                "coverage: a complete verified run is reported as complete",
                True,
                ["check", "--artifact", coverage_all, "--run", coverage_run],
                "all",
            ),
            (
                "coverage: a lane requiring enforcement cannot accept reduced coverage",
                False,
                [
                    "check",
                    "--artifact",
                    coverage_reduced,
                    "--run",
                    coverage_run,
                    "--require-verified",
                ],
                None,
            ),
        ]
        for name, expect_ok, args, output in coverage_cases:
            total += 1
            ok, detail = run_coverage_case(
                tmp, name, expect_ok=expect_ok, args=args, output=output
            )
            if ok:
                print(f"  ok    {name}")
            else:
                print(f"  FAIL  {name}")
                failures.append(detail)

        # G10 must reject Groq-shaped material without reproducing the value.
        # Built at runtime so the synthetic token is not itself committed as a literal.
        gsk_token = "gsk_" + "SYNTHETICSENTINEL" + "0123456789abcdef"
        for name, token, expect_fail in [
            ("G10 rejects gsk-shaped tokens", gsk_token, True),
            ("G10 accepts benign source", "let version = 1;", False),
        ]:
            total += 1
            ok, detail = run_g10_case(tmp, name, token, expect_fail)
            if ok:
                print(f"  ok    {name}")
            else:
                print(f"  FAIL  {name}")
                failures.append(detail)

        # The authority-surface drift check. A forbidden list that silently goes stale is
        # how the original bypasses existed: G2d reported `ok` on a tree that forged
        # authority three ways, because the symbols it looked for were not the ones the
        # exploits used.
        for where, name, expect_fail in DRIFT_CASES:
            total += 1
            root = os.path.join(tmp, "drift")
            shutil.rmtree(root, ignore_errors=True)
            fx = Fixture(root)
            if where == "policy":
                fx.write("crates/orxnud-policy/src/authority.rs", drift_policy(name))
            elif where == "capability":
                fx.write("crates/orxnud-capability/src/dispatch.rs", drift_capability(name))
            fx.write("crates/orxnud-domain/src/lib.rs", mutated_domain(name))
            result = fx.gate("G2d")
            rejected = result.returncode != 0
            if rejected == expect_fail:
                print(f"  ok    {where}: {name}")
            else:
                print(f"  FAIL  {where}: {name}")
                failures.append(
                    f"{where}: {name}\n     expected the gate to "
                    f"{'REJECT' if expect_fail else 'ACCEPT'}\n{result.stdout}\n{result.stderr}"
                )

        for name, source in G2D_TRANSFORMS:
            total += 1
            detail = run_transform(tmp, "G2d", "crates/orxnud-capability/src/a.rs", name, source)
            if detail is None:
                print(f"  ok    G2d transform: {name}")
            else:
                print(f"  FAIL  G2d transform: {name}")
                failures.append(detail)

        for name, source in G3_TRANSFORMS:
            total += 1
            detail = run_transform(tmp, "G3", "crates/orxnud-task/src/a.rs", name, source)
            if detail is None:
                print(f"  ok    G3 transform: {name}")
            else:
                print(f"  FAIL  G3 transform: {name}")
                failures.append(detail)

        for name, source in G3_LEGITIMATE_TRANSFORMS:
            total += 1
            detail = run_transform(
                tmp, "G3", "crates/orxnud-task/src/a.rs", name, source, expect_fail=False
            )
            if detail is None:
                print(f"  ok    G3 legitimate: {name}")
            else:
                print(f"  FAIL  G3 legitimate: {name}")
                failures.append(detail)

    print()
    if failures:
        print(f"{len(failures)} of {total} boundary-gate self-tests failed:")
        for f in failures:
            print(f"\n   {f}")
        return 1
    print(f"all {total} boundary-gate self-tests pass")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())