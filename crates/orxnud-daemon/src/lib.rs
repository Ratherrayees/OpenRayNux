// Modified by OpenRayNux contributors.
//! Composition root, lifecycle, and single-instance enforcement.
//!
//! # What is composed, and what is still absent
//!
//! [`Daemon::start`] builds every subsystem and reports that it did. It opens no
//! socket and spawns no process, and no capability is enabled — Phase 0-2 prohibit
//! a server and any working feature.
//!
//! What *is* operational is the task layer, in [`task_service`]: it opens the
//! database, migrates it, reclaims the previous run's leases, and refuses to start
//! if any of that fails. That is the part a user would lose work without, so it is
//! the part that runs rather than merely being wired.
//!
//! # Why the lifecycle is a state machine
//!
//! `Created → Starting → Running → Stopping → Stopped`, with `Failed` reachable
//! from anywhere. Modelled as a type rather than a bool because the interesting
//! bug is a double start or a stop after failure, and a bool cannot express
//! "neither running nor stopped" — it forces one of those answers.
//!
//! # Single-instance without a listener
//!
//! A daemon needs one instance per machine, but Phase 1 opens no socket, so the
//! lock cannot be a bound address. [`InstanceLock`] is a *plan*: the identity of
//! the lock, where it would live, and the check that no other instance holds it.
//! Phase 2 supplies the actual filesystem or socket primitive; what is
//! implemented and tested now is the decision logic — including that a stale lock
//! from a crashed process is distinguishable from a live one.
//!
//! # The dispatcher this daemon composes
//!
//! [`Daemon::compose`] wires the **governed** dispatcher —
//! `orxnud_capability::dispatch::Dispatcher`, the one that runs all nine stages —
//! and installs the real [`SandboxExecutionBackend`] as its only execution
//! backend. It deliberately does **not** compose
//! `orxnud_capability::Dispatcher` from the crate root, which is the Phase-1
//! registry-resolution shell: it performs no policy evaluation, consults no
//! authority, and reaches no process.
//!
//! # Why the dispatcher is a borrow, not a field
//!
//! The governed dispatcher holds `&'p mut PolicyEngine`. A struct cannot contain
//! both an owned `PolicyEngine` and a mutable borrow of itself, so the dispatcher
//! cannot be a field of [`Daemon`] — not without taking ownership of the engine
//! inside the dispatcher, which would undo the single-writer guarantee ADR-0006
//! documents and that the register records as V-41.
//!
//! So the daemon **owns** everything the dispatcher needs — the one policy engine,
//! the adapter bundles, and the execution backend — and [`Daemon::dispatcher`]
//! lends them out for the duration of one borrow. That is not a workaround for the
//! borrow checker; it is a stricter version of the invariant. Two governed
//! dispatchers cannot exist at once, because the second borrow would not compile.
//! `PolicyEngine` also owns the one audit chain that policy writes to, so the
//! daemon reads its audit depth through the engine rather than keeping a second,
//! always-empty chain of its own.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod execution_control;
pub mod http_provider;
mod instance_ownership;
pub mod observation;
pub mod proposer;
mod read_approval_challenge;
mod read_dispatch_authorization;
pub mod runtime;
/// The serving loop and the bounds that govern it. See the module documentation for
/// what changed and, more usefully, what deliberately did not.
pub mod serve;
pub mod task_service;
pub mod transport;

/// Test support: a file-backed secret store, for suites that must not read a
/// developer's own credential.
///
/// Compiled out of release builds, so a shipped binary has no route to it.
#[cfg(debug_assertions)]
pub mod test_support;

use std::sync::Arc;

use orxnud_capability::dispatch::{AdapterRegistry, ExecutionBackend};
use orxnud_capability::subprocess::SandboxExecutionBackend;
use orxnud_capability::{CapabilityDeclaration, CapabilityRegistry};
use orxnud_config::{ConfigSchemaVersion, LayeredConfig};
use orxnud_domain::enums::{DataClass, RiskClass};
use orxnud_domain::ids::{CapabilityId, RequestId};
use orxnud_domain::platform::SecretsContract;
use orxnud_obs::TracingPlan;
use orxnud_policy::{Grant, PolicyEngine};
use orxnud_store::Store;
use orxnud_store::security_state::{SqliteApprovalLedger, SqliteAuditJournal};

/// Where the daemon keeps its runtime state.
///
/// A path, not an open file. Phase 1 records *where* state would live without
/// creating it, because creating a data directory is a side effect on the user's
/// machine and §8 forbids application state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Paths {
    /// The root directory for all daemon state.
    pub root: std::path::PathBuf,
    /// The SQLite database file.
    pub database: std::path::PathBuf,
    /// The audit journal file.
    pub audit: std::path::PathBuf,
    /// Where a single-instance lock would be placed.
    pub instance_lock: std::path::PathBuf,
    /// Where logs would be written, if not to stderr.
    pub log: std::path::PathBuf,
}

/// The sandbox mount a granted path would overlap, if any.
///
/// # Why this is a function and not inline in `prepare_state_paths`
///
/// The overlap rule is a pure property of two path sets — the granted paths and the
/// mounts the backend will build — and it is the single most security-relevant line in
/// the validation. Inlined, the only way to exercise it was to construct a real
/// directory beneath `/usr`, which needs root, so on an ordinary run the rule was never
/// tested at all and a green integration test proved nothing. Extracted, it is tested
/// directly against the real mount sets, with no privilege required.
///
/// # The two sets, and why they are separate
///
/// **Host-backed** destinations are compared in *both* their literal and canonical
/// forms, because those are different namespaces: on a merged-`/usr` host the mount is
/// spelled `/bin` while its content comes from `/usr/bin`. Adding forms can only ever
/// reject more, never less, so the union is safe.
///
/// **Sandbox-created** destinations (`/proc`, `/dev`) are compared literally. They are
/// built by the sandbox inside its own root and have no host alias to resolve.
///
/// Both are read from `orxnud_platform_sandbox`, which owns `build_command`, so this
/// cannot drift from what is actually mounted.
pub(crate) fn mount_overlap(
    granted: &std::path::Path,
) -> Option<(std::path::PathBuf, &'static str)> {
    for candidate in orxnud_platform_sandbox::host_backed_bind_destinations() {
        let mut forms = vec![std::path::PathBuf::from(candidate)];
        // A candidate whose canonical form cannot be resolved is still compared in its
        // literal form, and the granted side is already canonical, so an unresolvable
        // mount destination cannot silently stop being an overlap.
        if let Ok(resolved) = std::fs::canonicalize(candidate)
            && !forms.contains(&resolved)
        {
            forms.push(resolved);
        }
        for form in forms {
            if orxnud_platform_fs::is_within(granted, &form) {
                return Some((form, "host-backed"));
            }
        }
    }
    for destination in orxnud_platform_sandbox::bwrap_created_destinations() {
        let form = std::path::PathBuf::from(destination);
        if orxnud_platform_fs::is_within(granted, &form) {
            return Some((form, "sandbox-created"));
        }
    }
    None
}

/// Validates a state root and its workspace, and returns the paths that passed.
///
/// # What is checked
///
/// Every component from `/` down is walked descriptor-relatively with `O_NOFOLLOW`, so
/// a symlinked component is refused where it appears rather than followed. Ownership,
/// mode, and the absence of writable ancestors are checked per component, and the leaf
/// is tightened to `0700` — which is the behaviour an existing world-readable root has
/// always had, preserved rather than replaced.
///
/// The workspace is validated independently and then checked for containment: it must
/// be a real directory beneath the canonical state root. A workspace that is a symlink
/// pointing out of the root would otherwise be the thing the sandbox binds, which is a
/// violation of the workspace boundary with the state root looking perfectly healthy.
///
/// # Where the mount rules come from
///
/// The overlap and collision rules are **not** written here**. They are read from
/// `orxnud_platform_sandbox`, which owns `build_command` and therefore owns the answer
/// to "what will be mounted". A second copy in this crate would be a second answer, and
/// the two drifting apart is how a validator ends up rejecting nothing.
///
/// The comparison is done in host-canonical space on both sides. On a merged-`/usr`
/// host, `realpath("/bin")` is `/usr/bin` while the mount is still spelled `/bin`, so
/// comparing a canonical workspace against the literal candidate alone would miss the
/// overlap — the union of literal and resolved forms is what closes it, and adding
/// forms can only ever reject more, never less.
///
/// # What is not checked here
///
/// The helper executable. Its integrity — link count, ownership, mode, capabilities —
/// is S3's subject, not this function's, and conflating them would make both harder to
/// reason about. What *is* checked here is only whether the helper's location would be
/// mounted, because that is a property of the path layout rather than of the binary.
///
/// # Errors
///
/// [`crate::runtime::RuntimeError::SecurityState`] naming the component and the rule.
/// Nothing is left behind: any directory this call created is removed before the error
/// is returned.
pub fn prepare_state_paths(paths: Paths) -> Result<PreparedPaths, crate::runtime::RuntimeError> {
    use orxnud_platform_fs::{
        Creation, DirPolicy, ModeAction, ValidationError, is_within, validate_dir,
    };

    let refused = |why: ValidationError| {
        crate::runtime::RuntimeError::SecurityState(format!("state root: {why}"))
    };

    let uid = orxnud_platform_fs::effective_uid();

    // The first directory this daemon is entitled to create: the root itself for an
    // explicit root, and `$HOME/.local` for the default layout, because `.local` and
    // `state` are application-owned and a clean install does not create them. Walking
    // up from the root over the names this product owns gives both answers from one
    // rule, and — for `/var/lib/orxnud` — refuses to create `/var/lib`, which is not
    // this program's to make.
    let root = paths.root.clone();
    // `beneath` is the path ending at the **first** application-owned component, which
    // is what makes both the default and the explicit layouts come out right:
    //
    //   ~/.local/state/orxnud  -> ~/.local        (`.local` is ours to create)
    //   /var/lib/orxnud        -> /var/lib/orxnud (only the leaf is; `/var/lib` is not)
    //   /srv/orxnud            -> /srv/orxnud
    //
    // Everything above it must already exist, because creating `/home` or `/var/lib` is
    // not this program's job. Note it stops at the *first* owned component rather than
    // accumulating them: for the default layout that is `$HOME/.local`, and `.local` is
    // the boundary, not `.local/state/orxnud`.
    let mut beneath = std::path::PathBuf::new();
    for component in root.components() {
        beneath.push(component.as_os_str());
        let name = component.as_os_str();
        if name == "orxnud" || name == "state" || name == ".local" {
            break;
        }
    }

    let state_root = validate_dir(
        &root,
        &DirPolicy {
            creation: Creation::From {
                beneath: beneath.to_path_buf(),
            },
            // Tighten: an existing world-readable root is corrected, as it always was.
            mode: ModeAction::Tighten,
            // A state root in the system temporary directory is a real layout, and the
            // bounded sticky rule is what makes it acceptable without widening the
            // guarantee into the same-uid case.
            allow_sticky_ancestor: true,
        },
        uid,
    )
    .map_err(refused)?;

    let workspace_path = root.join("workspace");
    let workspace = validate_dir(
        &workspace_path,
        &DirPolicy {
            // The workspace is created beneath the state root, never beside it.
            creation: Creation::From {
                beneath: state_root.canonical.clone(),
            },
            // Require: an existing workspace may already hold a capability's output, and
            // its mode is not this walk's to restate.
            mode: ModeAction::Require,
            allow_sticky_ancestor: true,
        },
        uid,
    )
    .map_err(refused)?;

    // Containment, after both are canonical. A workspace that is a symlink out of the
    // root is refused by the walk above; a workspace that is a *real* directory outside
    // the root — reachable only through a canonical root that differs from the
    // caller's spelling — is caught here, which is why the check is not redundant.
    if !is_within(&workspace.canonical, &state_root.canonical) {
        return Err(crate::runtime::RuntimeError::SecurityState(format!(
            "state root: the workspace at {} is not inside the state root at {}; a              workspace the daemon did not choose must not be granted to a sandbox",
            workspace.canonical.display(),
            state_root.canonical.display()
        )));
    }

    // The paths that will be granted to the sandbox: the workspace, and the helper that
    // `sibling_executable` will find beside the daemon. Both are checked, because both
    // reach `build_command` as a bind.
    let mut granted: Vec<std::path::PathBuf> = vec![workspace.canonical.clone()];
    if let Some(helper) = orxnud_platform_fs::sibling_executable("orxnud-fswrite") {
        granted.push(helper);
    }

    for path in &granted {
        let label = if path == &workspace.canonical {
            "workspace"
        } else {
            "helper"
        };
        // A helper beneath a host-backed tree is refused only when that tree is
        // modifiable, because the precondition is attacker-influenced *content* in
        // mounted trees, not the presence of a mount. A root-owned, non-writable system
        // directory — `/usr/local/bin` beside the daemon — is a normal installation, and
        // refusing it would break every standard install to no security gain. The
        // workspace is granted read-write, so it is exactly the tree whose contents
        // *are* influenceable, and it gets no exemption.
        let Some((mounted, _kind)) = mount_overlap(path) else {
            continue;
        };
        if label == "helper"
            && orxnud_platform_fs::is_root_owned_and_not_writable_by_others(&mounted)
        {
            continue;
        }
        return Err(crate::runtime::RuntimeError::SecurityState(format!(
            "state root: the {label} at {} is beneath {}, which the sandbox mounts; a bind \
             destination inside an earlier mount can have its parent components resolved \
             by the sandbox tool",
            path.display(),
            mounted.display()
        )));
    }

    Ok(PreparedPaths {
        inner: Paths {
            root: state_root.canonical,
            database: paths.database,
            audit: paths.audit,
            instance_lock: paths.instance_lock,
            log: paths.log,
        },
    })
}

/// Paths that have been validated, and may be used.
///
/// # Why this type exists
///
/// [`Paths`] is a spelling exercise: it joins a root to five names and checks nothing.
/// Handing one to the runtime therefore hands it an unvalidated path, and a state root
/// beneath `/usr` — or a workspace that is a symlink out of the root — would reach the
/// sandbox as a bind destination before anyone had looked at it.
///
/// So this type is the gate. Its field is private, [`prepare_state_paths`] is the only
/// thing that can build one, and every runtime constructor takes it rather than
/// [`Paths`]. The result is that "the daemon started" and "the state root and workspace
/// were validated" are the same statement, enforced by the type rather than by a
/// convention a future caller could forget.
///
/// # What it does not do
///
/// It does not make the paths immutable. A directory can still be renamed or replaced
/// after validation by a process running as the daemon's own uid; that exclusion is
/// recorded in [`orxnud_platform_fs::validate_dir`]'s module header and is a threat-model
/// boundary, not something a wrapper type can close.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedPaths {
    inner: Paths,
}

impl PreparedPaths {
    /// The validated paths.
    pub(crate) fn paths(&self) -> &Paths {
        &self.inner
    }

    /// Builds one without validation.
    ///
    /// # Why this exists and why it is not public
    ///
    /// The runtime's own tests construct a daemon from paths that are known-good by
    /// construction — a temporary directory the test just made, owned by the test, with
    /// no symlinks in it — and running the full validation there would make every test
    /// pay for a property it has already arranged. So the escape hatch exists, is
    /// crate-private, and is greppable: anything reaching for it is a test, and a test
    /// that reaches for it for another reason is the thing to review.
    #[cfg(test)]
    pub(crate) fn unchecked(inner: Paths) -> Self {
        Self { inner }
    }

    /// The validated paths, for callers outside this crate.
    ///
    /// Read-only: a caller may inspect the canonical locations but cannot substitute
    /// its own, because the private field is what makes the invariant hold.
    #[must_use]
    pub fn paths_ref(&self) -> &Paths {
        &self.inner
    }
}

impl Paths {
    /// Derives every path from a root.
    ///
    /// One function rather than five independent ones so a caller cannot end up
    /// with a database outside the state root — which is the shape of bug that
    /// leaves an orphaned file the uninstall path does not know about.
    #[must_use]
    pub fn under(root: impl Into<std::path::PathBuf>) -> Self {
        let root = root.into();
        Self {
            database: root.join("state.db"),
            audit: root.join("audit.log"),
            instance_lock: root.join("daemon.lock"),
            log: root.join("daemon.log"),
            root,
        }
    }

    /// The directory sandboxed capabilities may write inside.
    ///
    /// Inside the state root, so it is covered by the same "the daemon owns this tree"
    /// reasoning as the database and the journal, and so a state root on a different
    /// filesystem cannot accidentally expose a capability to a workspace it did not
    /// choose. Derived by one function rather than open-coded at each use, because a
    /// second derivation is a second answer to "where may this write".
    #[must_use]
    pub fn workspace(&self) -> std::path::PathBuf {
        self.root.join("workspace")
    }

    /// Creates the state root if it is absent, and restricts it to its owner.
    ///
    /// # Why the root is the boundary
    ///
    /// The state root holds the database, the audit journal, the approval
    /// ledger and the capability workspace. The platform creates those files
    /// with the process's umask applied — `0644` under the common `022` — so
    /// without a restriction on the *directory* every other account on the
    /// machine can read them, whatever mode the files themselves carry.
    ///
    /// The directory is therefore restricted to `0700` before anything is
    /// created inside it, and the mode is set **exactly** rather than inherited
    /// from the umask: `mkdir` masks the requested mode, so a `0700` request
    /// can arrive as `0000` under a permissive umask, and only a second,
    /// explicit change makes it `0700` rather than "whatever the umask
    /// allowed".
    ///
    /// # What it does not touch
    ///
    /// Missing *parents* of the root are created with the platform's default
    /// mode and an existing parent's mode is never changed. The root is the one
    /// directory this product owns; the directories above it belong to the
    /// user's account layout.
    ///
    /// # When it runs
    ///
    /// Before the database is opened, so the file SQLite creates is never
    /// reachable by another account even for the moment between its creation
    /// and its own restriction.
    ///
    /// # Errors
    ///
    /// If the directory cannot be created or its mode cannot be set. A failure
    /// is fatal to the start: a daemon that cannot make its own state private
    /// should not serve requests against it.
    /// # What the answer means
    ///
    /// `Restricted` when the state root is owner-only, and `NotApplicable` when the
    /// platform has no owner-only mechanism — which is **not** a pass, and which the
    /// daemon reports rather than records as a protection it did not apply.
    pub fn ensure_state_root(&self) -> std::io::Result<orxnud_domain::platform::PrivacyOutcome> {
        orxnud_platform_fs::create_private_dir(&self.root)
    }

    /// Creates the workspace directory if it is absent.
    ///
    /// Called during composition rather than lazily at first dispatch, so a capability
    /// cannot be blamed for a missing directory, and so the directory's permissions are
    /// set once at a place a reader will look. Idempotent: an existing workspace is
    /// left exactly as it is, because a side-effecting capability may have put files in
    /// it and this runs on every start.
    ///
    /// # Errors
    ///
    /// If the directory cannot be created.
    pub fn ensure_workspace(&self) -> std::io::Result<orxnud_domain::platform::PrivacyOutcome> {
        let ws = self.workspace();
        if ws.is_dir() {
            // An existing workspace is left exactly as it is -- a side-effecting
            // capability may have put files in it. The mode it happens to have is
            // therefore not this function's to restate, and the answer is
            // `NotApplicable`: nothing was restricted here.
            return Ok(orxnud_domain::platform::PrivacyOutcome::NotApplicable);
        }
        // Owner-only, like the database and the socket: this tree holds the output of a
        // High-risk capability, so it must not be group- or world-readable.
        //
        // Asked of the platform crate rather than done here. It used to be an
        // unconditional `std::os::unix::fs::PermissionsExt` in this file, which gate G3
        // could not see -- it greps for `cfg`, not for a platform API -- and which broke
        // the MSVC build outright.
        //
        // The platform crate creates it *and* sets the mode exactly, rather than
        // creating it at the umask's mode and restricting it afterwards: the
        // window between the two is then a window in which the directory is
        // too strict rather than too open.
        orxnud_platform_fs::create_private_dir(&ws)
    }

    /// Every path this configuration would use, for `doctor` output.
    #[must_use]
    pub fn all(&self) -> Vec<&std::path::Path> {
        vec![
            &self.root,
            &self.database,
            &self.audit,
            &self.instance_lock,
            &self.log,
        ]
    }
}

/// The daemon's lifecycle state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LifecycleState {
    /// Built but not started.
    Created,
    /// Start in progress.
    Starting,
    /// Running.
    Running,
    /// Stop in progress.
    Stopping,
    /// Stopped, cleanly.
    Stopped,
    /// Stopped because of a failure.
    Failed,
}

impl LifecycleState {
    /// Whether the daemon is running.
    #[must_use]
    pub fn is_running(self) -> bool {
        matches!(self, Self::Running)
    }

    /// Whether start may be called.
    #[must_use]
    pub fn can_start(self) -> bool {
        matches!(self, Self::Created | Self::Stopped)
    }

    /// Whether stop may be called.
    #[must_use]
    pub fn can_stop(self) -> bool {
        matches!(self, Self::Running | Self::Starting | Self::Failed)
    }

    /// Whether a start or stop is already in flight.
    #[must_use]
    pub fn is_transitioning(self) -> bool {
        matches!(self, Self::Starting | Self::Stopping)
    }
}

impl std::fmt::Display for LifecycleState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            Self::Created => "created",
            Self::Starting => "starting",
            Self::Running => "running",
            Self::Stopping => "stopping",
            Self::Stopped => "stopped",
            Self::Failed => "failed",
        };
        f.write_str(s)
    }
}

/// A lifecycle refusal.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LifecycleError {
    /// The daemon is already running.
    #[error("cannot start: the daemon is already running")]
    AlreadyRunning,

    /// The daemon has not been started.
    #[error("cannot stop: the daemon is not running")]
    NotRunning,

    /// A start or stop is already in flight.
    #[error("cannot {requested}: a {in_flight} transition is already in progress")]
    TransitionInFlight {
        /// What was asked for.
        requested: &'static str,
        /// What is already happening.
        in_flight: &'static str,
    },

    /// Another instance holds the lock.
    #[error("another instance is already running (lock held by pid {pid})")]
    AlreadyRunningElsewhere {
        /// The holder's process id.
        pid: u32,
    },

    /// A store could not be opened.
    #[error("the store could not be opened: {0}")]
    Store(String),

    /// Durable security state could not be established.
    ///
    /// `what` names the mechanism and `reason` says what it answered, so a caller
    /// can tell "the audit journal does not verify" from "the approval ledger is
    /// unwritable" — one is a corrupted history, the other an outage, and they
    /// want different responses.
    #[error("could not establish {what}: {reason}")]
    SecurityState {
        /// Which mechanism.
        what: &'static str,
        /// What it answered.
        reason: String,
    },
}

/// What an instance lock holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LockHolder {
    /// The process id of the holder.
    pub pid: u32,
    /// When it was acquired, ms since epoch.
    pub at_ms: i64,
}

impl LockHolder {
    /// Whether the holding process still appears to be alive.
    ///
    /// Phase 1 does **not** call into the OS to check: probing a pid is racy
    /// (the pid may have been reused) and platform-specific, and `platform-*` is
    /// where such a call belongs. What is implemented here is the *decision*:
    /// given a liveness answer, should the lock be taken or declared stale.
    #[must_use]
    pub fn should_yield_to(&self, holder_alive: bool, started_alive: bool) -> bool {
        // A live holder always wins. A dead holder does not: the lock is stale.
        // `started_alive` exists so a caller can distinguish "the daemon I asked
        // about is running" from "some process with this pid exists".
        !holder_alive && started_alive
    }
}

/// A single-instance lock, as a plan rather than a live lock.
///
/// The path and the holder's identity are decided here; acquiring the primitive
/// is Phase 2, because Phase 1 opens no socket and creates no files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstanceLock {
    path: std::path::PathBuf,
    held_by: Option<LockHolder>,
}

impl InstanceLock {
    /// A lock at `path`, believed unheld.
    #[must_use]
    pub fn at(path: impl Into<std::path::PathBuf>) -> Self {
        Self {
            path: path.into(),
            held_by: None,
        }
    }

    /// Where the lock would live.
    #[must_use]
    pub fn path(&self) -> &std::path::Path {
        &self.path
    }

    /// Who holds it, if anyone.
    #[must_use]
    pub fn holder(&self) -> Option<LockHolder> {
        self.held_by
    }

    /// Records a holder.
    #[must_use]
    pub fn held_by(mut self, holder: LockHolder) -> Self {
        self.held_by = Some(holder);
        self
    }

    /// Decides whether this instance may start.
    ///
    /// # Errors
    ///
    /// [`LifecycleError::AlreadyRunningElsewhere`] when a live instance holds the
    /// lock. A lock whose holder is dead is treated as stale and does not block —
    /// otherwise one crash would require manual cleanup before the daemon could
    /// ever run again.
    pub fn acquire(&self, holder_alive: bool, started_alive: bool) -> Result<(), LifecycleError> {
        let Some(existing) = self.held_by else {
            return Ok(());
        };
        if existing.should_yield_to(holder_alive, started_alive) {
            return Ok(());
        }
        Err(LifecycleError::AlreadyRunningElsewhere { pid: existing.pid })
    }
}

/// Everything the governed dispatcher needs, owned by the daemon.
///
/// # Why this is a type
///
/// `orxnud_capability::dispatch::Dispatcher` *borrows* its policy engine and
/// secret store, so it cannot itself be stored on [`Daemon`]. What the daemon
/// owns is the configuration the dispatcher is built from: the adapter bundles and
/// the one execution backend. Holding them here is what makes [`Daemon::compose`]
/// a composition root rather than a factory that discards its work.
///
/// # Why `Debug` is hand-written
///
/// `Arc<dyn ExecutionBackend>` cannot be derived. A derived `Debug` would either
/// not compile or, once someone boxed a handle, print whatever the backend chose
/// to expose. Reporting the two counts is both true and safe.
#[derive(Clone)]
pub struct DispatchWiring {
    /// Capability id to the implementation that satisfies it.
    ///
    /// Built by [`orxnud_capability::AdapterRegistry::shipped`], because an adapter
    /// is capability code and the set of them is that crate's business.
    ///
    /// An empty registry is the fail-closed state, not a gap: `Dispatcher::new`
    /// accepts one, and every dispatch is refused with `NoImplementation`.
    bundles: AdapterRegistry,
    /// The only route to a Tier-1 process.
    ///
    /// Not an `Option`, deliberately. The governed dispatcher does accept `None`
    /// and refuses a Tier-1 capability when it sees one, so an `Option` here would
    /// not be a safety hole — but it would make "this daemon has no sandbox" a
    /// state someone can write. Making the field non-optional means composition
    /// cannot express it, and the only way to lose the backend is to stop building
    /// a daemon.
    execution: Arc<dyn ExecutionBackend>,
}

impl DispatchWiring {
    /// The execution backend, for binding a per-attempt process control before dispatch.
    #[must_use]
    pub fn execution_backend(&self) -> Arc<dyn ExecutionBackend> {
        Arc::clone(&self.execution)
    }

    /// How many capabilities have an implementation.
    #[must_use]
    pub fn bundle_count(&self) -> usize {
        self.bundles.len()
    }

    /// Which registered capabilities expose `argv` payloads, how much, and which are
    /// permitted.
    ///
    /// The disclosure answer, derived from the bundles rather than written down, so it
    /// cannot drift from what the dispatcher will actually refuse.
    #[must_use]
    pub fn argv_payload_exposure(
        &self,
        permitted: &std::collections::BTreeSet<CapabilityId>,
    ) -> Vec<orxnud_capability::dispatch::ArgvPayloadExposure> {
        self.bundles
            .argv_payload_capabilities()
            .into_iter()
            .map(|mut e| {
                e.permitted = permitted.contains(&e.id);
                e
            })
            .collect()
    }

    /// Whether an execution backend is installed.
    ///
    /// Always `true`, and that is the useful part: it is a *structural* property,
    /// not a runtime observation. There is no code path that produces a
    /// `DispatchWiring` without a backend, so this cannot be false and a caller
    /// that branches on it is reading a compile-time fact.
    #[must_use]
    pub fn has_execution_backend(&self) -> bool {
        true
    }
}

impl std::fmt::Debug for DispatchWiring {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DispatchWiring")
            .field("bundles", &self.bundles.len())
            .field("execution_backend", &"installed")
            .finish()
    }
}

/// Everything the daemon is composed of.
///
/// The fields are read by `doctor` and asserted by tests; nothing here holds an
/// open handle, because nothing is open in Phase 1.
/// The policy view of every capability this build ships.
///
/// Kept beside the registry entries rather than inside them, because the two answer
/// different questions and collapsing them is how "declared" starts meaning "allowed":
/// the registry says what the code *can* do, this says what policy *permits*.
///
/// `(id, risk, max data class)`. `networked` is false for all of them today and
/// `cost` is 1, both stated at the grant site rather than inferred.
const SHIPPED_POLICY: [(&str, RiskClass, DataClass); 3] = [
    (
        orxnud_capability::text::WORD_COUNT_ID,
        RiskClass::Low,
        DataClass::Public,
    ),
    // High, and reachable only with a single-use, time-boxed, parameter-bound approval —
    // the same treatment `write-text` gets, and for the same reason: this one reads
    // workspace content out.
    //
    // This entry is new, and the reason is a defect this slice found rather than a
    // decision it made. `filesystem/read-text` was in `shipped_declarations()`, so the
    // dispatcher's registry held it and the proposer menu **offered it to the model** —
    // while policy had no declaration for it and refused every attempt as
    // `unknown-capability`. A capability the menu advertises and the pipeline always
    // refuses is not a governed capability; it is a broken promise. The two lists are
    // meant to agree (see `shipped_declarations`), and adding the entry is what makes
    // them agree.
    //
    // It is the first capability in this build whose output can leave the machine
    // (ADR-0045, ADR-0048), which is why enabling it is called out rather than treated as
    // bookkeeping. The grant below still has to exist and the approval still has to be
    // presented, so reaching it is a human round trip on every read.
    (
        orxnud_capability::read_text::READ_TEXT_ID,
        RiskClass::High,
        DataClass::Public,
    ),
    // High, and that is the whole point: policy refuses this one unless a single-use,
    // time-boxed, parameter-bound approval is presented. The grant below still has to
    // exist -- no grant is a refusal too -- so the capability is reachable only by the
    // two agreeing, which is what "governed" means here.
    (
        orxnud_capability::write_text::WRITE_TEXT_ID,
        RiskClass::High,
        DataClass::Public,
    ),
];

/// The policy set this build ships: deny-all, plus a standing grant per capability.
///
/// # Deny-all first, granted explicitly after
///
/// The base is `deny_all`, exactly as before this slice. A capability is reachable only
/// because a grant naming *it* was added here, so "no grant" remains the answer for
/// everything not on this list, and adding a capability means adding a grant rather
/// than loosening a default.
///
/// # Why the grants do not expire
///
/// They are standing grants for built-ins that read nothing, write nothing and resolve
/// no credential. `may_grant` is false, so a grant cannot mint authority for anything
/// else, and the capability each covers has no effect to abuse. A grant that needed
/// renewing on a timer would be a grant that arguably should not exist for a capability
/// this harmless — and a timer-driven permission is one that silently stops working.
fn shipped_policy_set(version: &str) -> orxnud_policy::PolicySet {
    let mut set = orxnud_policy::PolicySet::deny_all(version);
    for (id, _risk, max_class) in SHIPPED_POLICY {
        set = set.with_grant(Grant {
            id: orxnud_domain::ids::GrantId::new(format!("grant:{id}")),
            // A grant made by a machine is not a grant (ADR-0027). This names the
            // local user, which is who actually authorised shipping it.
            granted_by: orxnud_domain::ids::UserId::new("local"),
            capability: CapabilityId::new(id),
            max_data_class: max_class,
            // Never. A grant that could mint grants is an authority escalation.
            may_grant: false,
            expires_at_ms: i64::MAX,
            revoked: false,
        });
    }
    set
}

/// The budget this build ships: one global ceiling.
///
/// # What was measured before this was written
///
/// The obvious configuration — a funded `cost:low` and zeroed `cost:medium`/`high`/
/// `critical`, on the reasoning that it expresses "only Low may spend" — **does not
/// work**, and the failure is worth recording because it is silent in the source and
/// loud only at runtime.
///
/// The engine checks a cost with `permits_all`, which requires *every* declared
/// ceiling to permit it. So the four per-risk ceilings are conjunctive constraints on
/// one number, not four independent permissions: zeroing the upper three refuses the
/// Low-risk capability too, and the refusal names `cost:critical` as the ceiling that
/// bit. Verified against the running daemon before this comment was written.
///
/// A global ceiling is therefore the only shape that expresses anything true here.
///
/// # Why a global budget does not widen authority
///
/// The budget is one control among several, and it is the *coarsest* one. What
/// actually decides whether a capability may run is unchanged by this line: a
/// declaration must exist, a grant must exist and cover the data class, and a risk
/// class of High or above additionally requires a single-use, digest-bound approval.
/// A global ceiling cannot supply any of those. It bounds how much total work the
/// daemon will do before refusing, and nothing about *which* work that is.
///
/// The value is large because the only capability it funds is a pure in-process count
/// that costs 1 and touches nothing. A tight ceiling here would buy no safety — there
/// is no resource worth protecting — and would only mean a long-running daemon
/// eventually refuses harmless work for no reason. The ceiling exists to bound the
/// unbounded scopes, and `cost:low` is the one scope with nothing to bound.
fn shipped_budget() -> orxnud_policy::BudgetLedger {
    orxnud_policy::BudgetLedger::empty().with_global(1_000_000)
}

/// The one shipped capability that carries user content in `argv` (V-67).
///
/// Named in one place so the gate, the disclosure and the test seam cannot drift apart
/// into three copies of the same string.
const ARGV_PAYLOAD_EXPOSED_CAPABILITY_ID: &str = "filesystem/write-text";

/// **There is no configuration key and no environment variable that permits an
/// `argv` payload.** Not a missing feature -- a decision, recorded here so the next
/// reader does not "fix" it.
///
/// The plan's R-1 names two postures: refuse, or continue the exposure under an owner
/// decision **with a stated bounded period, a named host model, and a review date**
/// (`docs/12-verification-register.md` V-67, R-1). A configuration value is not that decision. It carries no
/// approver, no expiry and no review date, and it is settable by *anything* running as
/// the user -- a shell profile, a CI job, a compromised dependency -- none of which is
/// an owner accepting a risk on the record. Shipping one would have meant describing an
/// indefinite bypass as the plan's "bounded, owner-approved exception", which is the
/// specific misreading R-1 exists to prevent.
///
/// So the exception is refused by configuration, permanently, until ADR-0054 Decision 7's
/// R-1 evidence conditions are met **and** an explicitly authorised policy change
/// lifts the default refusal. The transport change that removed the payload from
/// `argv` has landed; the refusal outlived it, deliberately. The governed-path test
/// suites grant it through a **named code seam**
/// instead -- see `Runtime::start_permitting_argv_payload_exposure` -- which is a source
/// change that lands in review, rather than a value that appears in an environment.
/// Declares every shipped capability in the registry.
///
/// The registry is the answer to "what does this build implement?", so it is populated
/// at composition — before any policy question is asked. A capability that is declared
/// but not granted is refused by policy; a capability that is granted but not declared
/// cannot be resolved. Both directions are refusals, which is the point.
fn register_shipped_declarations(registry: &mut CapabilityRegistry) {
    for declaration in shipped_declarations() {
        registry
            .register(declaration)
            .expect("a shipped capability must not be declared twice");
    }
}

/// Every shipped declaration, in one list.
///
/// A single list so the registry, the bundles and the policy table cannot drift apart:
/// three hand-written lists would eventually disagree, and the disagreement would be a
/// capability that is declared but unresolvable, or resolvable but undeclared.
fn shipped_declarations() -> Vec<CapabilityDeclaration> {
    vec![
        orxnud_capability::text::declaration(),
        orxnud_capability::write_text::declaration(),
        orxnud_capability::read_text::declaration(),
    ]
}

/// Everything the daemon is composed of.
///
/// The fields are read by `doctor` and asserted by tests; nothing here holds an
/// open handle, because nothing is open in Phase 1.
#[derive(Debug, Clone)]
pub struct Components {
    /// Where state would live.
    pub paths: Paths,
    /// The capability registry. Empty in Phase 1.
    pub registry: CapabilityRegistry,
    /// What the governed dispatcher is built from.
    pub dispatch: DispatchWiring,
    /// The resolved configuration. No schema is defined yet.
    pub config: LayeredConfig,
    /// Capabilities permitted to carry user content in `argv`.
    ///
    /// Empty on every production path, and writable from exactly one place --
    /// `Daemon::with_argv_payload_exception_for_this_process`. Deliberately **not**
    /// read from `config`: a configuration value would be an unbounded, unattributed
    /// bypass, which is the thing R-1 forbids.
    pub permitted_argv_payload: std::collections::BTreeSet<CapabilityId>,
    /// The tracing description. No subscriber is installed.
    pub tracing: TracingPlan,
    /// The config schema version this build writes.
    pub config_version: ConfigSchemaVersion,
    /// The instance lock plan.
    pub instance: InstanceLock,
    /// The filesystem-identity capability every database open must present.
    ///
    /// # Why the composition root holds it
    ///
    /// ADR-0058 Decision 1: the capability is a trait in `orxnud-domain`,
    /// implemented by the platform layer, and **injected** into the store. The
    /// store cannot depend on `orxnud-platform-fs` — gate G2's layering forbids
    /// it — so the platform implementation has to arrive from here, where the
    /// platform is known.
    ///
    /// Decision 2: the capability is **required**. There is no default, no
    /// fallback, and no way to open a database without one. A default that
    /// reported "unknown" as "one name" would be the alias bypass reached
    /// through a different door, so the only implementations that exist are the
    /// real platform one and the ones a test writes for itself.
    ///
    /// # The Windows consequence
    ///
    /// `orxnud_platform_fs::OsIdentity` now has a native Windows path: it opens
    /// the path with `CreateFileW`, queries `FileIdInfo` and `FileStandardInfo`,
    /// and inspects the live SQLite main-database handle with
    /// `SQLITE_FCNTL_WIN32_GET_HANDLE`. It no longer answers `Unknown` merely
    /// because the platform is Windows. The earlier disposition — refuse every
    /// open on Windows because stable Rust could not report the required facts —
    /// is historical.
    ///
    /// Native Windows runtime behavior is now **measured for a focused scope**: the
    /// `windows-portability` lane compiled the workspace for MSVC and ran the
    /// focused identity suites on a hosted Windows runner (CI run 39611931128,
    /// 2026-10-21). The authoring host still cannot build for a Windows target,
    /// because the C toolchain is missing. Filesystems that cannot supply the
    /// required identity facts still answer `Unknown` and are refused, and the
    /// sidecar alias family is still unexecuted on Windows.
    pub identity: orxnud_platform_fs::OsIdentity,
}

impl Components {
    /// How many capabilities are enabled.
    ///
    /// Phase 1's exit criterion is zero, exposed so a test can assert it rather
    /// than a reader having to take it on trust.
    #[must_use]
    pub fn enabled_capabilities(&self) -> usize {
        self.registry.enabled_count()
    }

    /// Whether any capability is enabled.
    #[must_use]
    pub fn has_enabled_capabilities(&self) -> bool {
        self.enabled_capabilities() > 0
    }

    /// A multi-line summary, for `doctor`.
    ///
    /// `audit_entries` is passed in rather than read from a field, because the
    /// journal that matters is the one inside the policy engine and this type does
    /// not hold it. See [`Daemon::audit_len`].
    #[must_use]
    pub fn describe(&self, audit_entries: usize) -> String {
        let mut s = String::new();
        s.push_str(&format!(
            "capabilities enabled: {}\n",
            self.enabled_capabilities()
        ));
        s.push_str(&format!(
            "capabilities registered: {}\n",
            self.registry.ids().len()
        ));
        s.push_str(&format!(
            "capability implementations: {}\n",
            self.dispatch.bundle_count()
        ));
        s.push_str("execution backend: installed\n");
        s.push_str(&format!("config schema version: {}\n", self.config_version));
        s.push_str(&format!("tracing: {}\n", self.tracing.describe()));
        s.push_str(&format!("audit entries: {audit_entries}\n"));
        s.push_str(&format!("config keys: {}\n", self.config.keys().len()));
        s.push_str(&format!("state root: {}", self.paths.root.display()));
        s
    }
}

/// The daemon.
#[derive(Debug)]
pub struct Daemon {
    components: Components,
    state: LifecycleState,
    /// The policy engine the daemon would evaluate actions through.
    ///
    /// Held but not called: Phase 1 authorises nothing, because there is nothing
    /// to authorise. Constructing it here is deliberate — a composition root that
    /// does not hold its policy engine would be a root that cannot be wired
    /// without editing it, and Phase 2 would then have to change the composition
    /// root rather than extend it. Exposed by [`Daemon::policy`] so the wiring is
    /// inspectable rather than merely present.
    policy: PolicyEngine,
    started_with: Option<RequestId>,
    /// The preview-challenge state.
    ///
    /// Held on the daemon, which lives inside the single governed mutex, so it is
    /// **shared across client connections** — the client asks for a preview on one
    /// connection and would approve on another — and it disappears when the daemon
    /// runtime is recreated, which invalidates every outstanding challenge.
    challenges: crate::read_approval_challenge::ChallengeState,
    /// The read-dispatch authorizations.
    ///
    /// A digest-valid approval proves the *operation* was approved; it does not prove
    /// the daemon issued that approval through a path a human reviewed. This registry
    /// holds the digests the daemon itself created through a permitted
    /// proposal-approval path, and a read dispatch requires one.
    ///
    /// Held on the daemon, so it is shared across client connections and disappears
    /// when the runtime is recreated. A read approval persisted before a restart
    /// therefore cannot dispatch afterwards: that is the fail-closed direction.
    read_authorizations: crate::read_dispatch_authorization::ReadDispatchAuthorizations,
    /// The clock the read authorizations are timed against. Monotonic and
    /// runtime-relative, so a wall-clock step cannot extend an authorization.
    read_clock: crate::read_approval_challenge::MonotonicClock,
}

impl Daemon {
    /// Composes a daemon over `paths`.
    ///
    /// Opens nothing and creates nothing. The name says *compose* for that reason.
    ///
    /// # What this wires
    ///
    /// * a deny-all [`PolicyEngine`] — the composition root is not where
    ///   permissions are granted;
    /// * an empty [`CapabilityRegistry`] and an empty adapter-bundle map, so every
    ///   dispatch is refused as `NoImplementation` rather than reaching an
    ///   adapter that does not exist;
    /// * the real [`SandboxExecutionBackend`], chosen by the sandbox crate for
    ///   this host. Constructing it touches nothing: the runner is selected at
    ///   compile time and a not-yet-cancelled flag is the only state it holds. The
    ///   probe that asks whether the host *can* sandbox happens at dispatch time,
    ///   where a refusal is actionable.
    #[must_use]
    pub fn compose(paths: PreparedPaths) -> Self {
        let mut daemon = Self::compose_inner(paths);
        daemon.install_shipped_declarations();
        daemon
    }

    /// Grants the argv-payload exception to **this process only**.
    ///
    /// The code-level counterpart to the configuration route that was deliberately not
    /// built. It exists so the governed-path suites can measure approval, single use,
    /// expiry, settlement and the audit record against a capability that actually
    /// executes, and it is the *only* way to grant it — see the note above.
    ///
    /// Deliberately not reachable from configuration, from the environment, or from
    /// any command-line flag, so that the exception is a reviewable source change rather
    /// than a value.
    ///
    /// **Not removed by the transport change.** S-17 has landed and the payload no
    /// longer travels in `argv`; ADR-0054 Decision 7 keeps the default refusal in
    /// force anyway, pending the R-1 evidence conditions. This helper therefore
    /// remains only for suites that must measure the governed path, and it retires
    /// when that evidence exists and the default refusal is lifted by an explicitly
    /// authorised policy change. Removing it is separate work from correcting the
    /// explanation of why it is still here.
    #[must_use]
    pub fn with_argv_payload_exception_for_this_process(mut self) -> Self {
        self.components
            .permitted_argv_payload
            .insert(CapabilityId::new(ARGV_PAYLOAD_EXPOSED_CAPABILITY_ID));
        self
    }

    fn compose_inner(paths: PreparedPaths) -> Self {
        // The registry and the bundles are *composition*: they say what this build
        // can do. `install_shipped_capabilities` separately says what policy permits,
        // and is called later because the policy engine is replaced when durable state
        // is attached. Keeping the two apart is what stops "declared" from silently
        // meaning "allowed".
        let mut registry = CapabilityRegistry::empty();
        register_shipped_declarations(&mut registry);
        let dispatch = DispatchWiring {
            bundles: orxnud_capability::dispatch::AdapterRegistry::shipped(
                &paths.paths().workspace(),
            ),
            execution: Arc::new(SandboxExecutionBackend::new()),
        };
        // Unwrap once, here: everything below works with the validated `Paths`, and
        // nothing above this line could have reached it without validation.
        let paths = paths.paths().clone();
        let instance = InstanceLock::at(paths.instance_lock.clone());
        let components = Components {
            paths,
            registry,
            dispatch,
            // No layer is seeded. The argv-payload exception is not reachable from
            // configuration, so there is nothing to seed and nothing for a value in a
            // file or an environment to widen.
            config: LayeredConfig::empty(),
            // And nothing is permitted here. The only writer of this set is
            // `with_argv_payload_exception_for_this_process`.
            permitted_argv_payload: std::collections::BTreeSet::new(),
            tracing: TracingPlan::new(),
            config_version: ConfigSchemaVersion::INITIAL,
            instance,
            // The real platform implementation, supplied by the composition root
            // because the store may not name a platform crate (ADR-0058).
            identity: orxnud_platform_fs::OsIdentity,
        };
        Self {
            components,
            state: LifecycleState::Created,
            policy: PolicyEngine::new(shipped_policy_set("daemon/1"), shipped_budget(), "daemon/1"),
            started_with: None,
            challenges: Default::default(),
            read_authorizations: Default::default(),
            read_clock: Default::default(),
        }
    }

    /// The current lifecycle state.
    #[must_use]
    pub fn state(&self) -> LifecycleState {
        self.state
    }

    /// The composed components.
    #[must_use]
    pub fn components(&self) -> &Components {
        &self.components
    }

    /// The capability registry.
    #[must_use]
    pub fn registry(&self) -> &CapabilityRegistry {
        &self.components.registry
    }

    /// What the governed dispatcher is built from.
    #[must_use]
    pub fn dispatch_wiring(&self) -> &DispatchWiring {
        &self.components.dispatch
    }

    /// The **governed** dispatcher: the one that evaluates authority, policy,
    /// approval and budget, resolves capabilities and credentials, runs Tier-1 work
    /// through the sandbox, verifies the effect, and hands the outcome to audit.
    ///
    /// This is the production entry point into the capability layer. It replaces
    /// the Phase-1 shell that `orxnud_capability::Dispatcher` provides: that type
    /// resolves an id against a registry and refuses, which is a real check but
    /// none of the nine stages.
    ///
    /// # Why it is a borrow
    ///
    /// It takes `&mut self`, because it takes `&'p mut PolicyEngine` — the single
    /// writer ADR-0006 documents and that the verification register records as
    /// V-41. Holding it for one borrow means two governed dispatchers cannot exist
    /// at once; that is the invariant stated as a type rather than as a convention.
    ///
    /// # `secrets`
    ///
    /// The secret store is borrowed rather than owned because a store is a handle
    /// to a process-wide facility (a Secret Service, DPAPI, a Keychain), not daemon
    /// state, and `orxnud-platform-secrets` exposes no portable constructor the
    /// daemon could call without deciding *which* backend to use — a configuration
    /// decision that belongs to configuration, not to the composition root.
    ///
    /// Nothing is skipped by the borrow. The returned dispatcher has the same nine
    /// stages, the same refusal paths, and the same single execution backend as
    /// every other governed dispatcher; there is no reduced variant.
    #[must_use]
    pub fn dispatcher<'p, S: SecretsContract>(
        &'p mut self,
        secrets: &'p S,
    ) -> orxnud_capability::dispatch::Dispatcher<'p, S> {
        let Self {
            policy, components, ..
        } = self;
        orxnud_capability::dispatch::Dispatcher::new(
            policy,
            secrets,
            components.dispatch.bundles.clone(),
        )
        .with_execution(components.dispatch.execution.clone())
        // Whatever the code seam granted. Empty on every production composition path,
        // because the only writer of that set is
        // `with_argv_payload_exception_for_this_process` -- never a config key, never
        // an environment variable, never a release-build flag.
        .with_permitted_argv_payload(components.permitted_argv_payload.clone())
    }

    /// How many records the audit chain policy writes to holds.
    ///
    /// Read through the policy engine, because `PolicyEngine` owns the chain and
    /// policy is what appends to it. A daemon that kept its own chain would report
    /// zero forever while policy recorded every authorisation.
    #[must_use]
    pub fn audit_len(&self) -> usize {
        self.policy.audit().len()
    }

    /// A multi-line summary, for `doctor`.
    #[must_use]
    pub fn describe(&self) -> String {
        self.components.describe(self.audit_len())
    }

    /// Opens the durable audit journal and the spent-approval ledger, and makes
    /// this daemon's policy engine use them.
    ///
    /// # Why this is separate from [`Self::compose`]
    ///
    /// `compose` opens nothing — a test asserts it — and these two adapters open a
    /// SQLite file each. So durability is a *step* a caller takes once the state
    /// root is known and the user has agreed to create it, not something that
    /// happens as a side effect of building a struct.
    ///
    /// # What changes when this succeeds
    ///
    /// * Every audit record the governed path writes is persisted, so the journal
    ///   survives the process and `restore` can verify it.
    /// * An approval spent in this process stays spent in the next one. Before this,
    ///   a restart returned every consumed approval to the pool, and the single-use
    ///   guarantee held only for one process lifetime.
    ///
    /// # Refusals
    ///
    /// Fails without changing the engine if the database cannot be opened, or if
    /// the existing journal **does not verify**. A corrupted audit history is
    /// reported, never repaired and never appended to: continuing from an
    /// unverified head would assert a chain nobody can check.
    ///
    /// # Errors
    ///
    /// [`LifecycleError::SecurityState`] naming what could not be established.
    pub fn attach_durable_security_state(
        &mut self,
        path: &std::path::Path,
    ) -> Result<(), LifecycleError> {
        let unavailable =
            |what: &'static str, e: String| LifecycleError::SecurityState { what, reason: e };
        let journal = SqliteAuditJournal::open(path, &self.components.identity)
            .map_err(|e| unavailable("audit journal", e.to_string()))?;
        self.policy
            .restore(&journal)
            .map_err(|e| unavailable("audit journal verification", e.to_string()))?;
        let ledger = SqliteApprovalLedger::open(path, &self.components.identity)
            .map_err(|e| unavailable("approval ledger", e.to_string()))?;
        self.policy = std::mem::replace(
            &mut self.policy,
            // A placeholder is needed only because `with_security_state` consumes
            // `self` and this method already holds a borrow. It is never observed:
            // the real engine replaces it on the very next line, and if that line
            // could not run we would already have returned.
            PolicyEngine::new(shipped_policy_set("daemon/1"), shipped_budget(), "daemon/1"),
        )
        .with_security_state(Box::new(journal), Box::new(ledger));

        // Only now. The engine above replaced the one `compose` built, so declarations
        // registered into the earlier one would be discarded — and a capability that
        // cannot write a durable audit record must not run at all. Installing here,
        // after the chain is durable, is the fail-closed position rather than a
        // sequencing convenience.
        self.install_shipped_declarations();
        Ok(())
    }

    /// Grants the capabilities this build ships, to the current policy engine.
    ///
    /// # Why policy is not a special case in the dispatcher
    ///
    /// A capability becomes reachable because a **grant** exists in a `PolicySet` and
    /// a **declaration** exists in the engine, both through the ordinary registration
    /// paths. There is no `if capability == ... { allow }` anywhere: if that were how
    /// this worked, the policy engine's decision would be advisory, and every other
    /// capability would be one refactor away from being allow-listed.
    ///
    ///
    /// The grants themselves cannot be added here — a `PolicySet` is built *before*
    /// the engine that holds it — so they arrive via [`shipped_policy_set`]. That is
    /// why registration is split in two rather than being one tidy method.
    fn install_shipped_declarations(&mut self) {
        for (id, risk, max_class) in SHIPPED_POLICY {
            self.policy
                .register(orxnud_policy::CapabilityDeclaration::new(
                    CapabilityId::new(id),
                    risk,
                    max_class,
                    // Not networked. Checked by policy for egress consent, and true here
                    // would be a lie about a capability that opens no socket.
                    false,
                    // One unit of the risk scope per invocation: cheap, but counted, so a
                    // capability cannot be free by being unmeasured.
                    1,
                ));
        }
    }

    /// Whether the policy engine's audit records are persisted.
    ///
    /// `false` means the journal is in-memory and dies with the process, which is
    /// correct for a test and wrong for a daemon that takes actions.
    #[must_use]
    pub fn has_durable_audit(&self) -> bool {
        self.policy.is_audit_durable()
    }

    /// The policy engine, for inspection.
    ///
    /// Read-only, so a caller cannot authorise an action through it by accident.
    /// The governed dispatcher borrows it mutably; see [`Self::dispatcher`].
    #[must_use]
    pub fn policy(&self) -> &PolicyEngine {
        &self.policy
    }

    /// The policy engine, mutably, so a record this crate builds itself can be appended
    /// through the same chain and journal every other record goes through.
    ///
    /// Narrow on purpose: appending writes history and grants nothing, so the invariants
    /// `orxnud-policy` owns — authorisation, budget, approval consumption — cannot be
    /// reached through it. It exists for the disclosure record, which is the consequence of
    /// an approval rather than a decision policy makes (ADR-0045).
    pub fn policy_mut(&mut self) -> &mut PolicyEngine {
        &mut self.policy
    }

    /// Starts the daemon.
    ///
    /// # Errors
    ///
    /// [`LifecycleError::AlreadyRunning`] on a second start,
    /// [`LifecycleError::TransitionInFlight`] while a transition is in progress,
    /// or [`LifecycleError::AlreadyRunningElsewhere`] when another instance holds
    /// the lock.
    pub fn start(&mut self) -> Result<(), LifecycleError> {
        if self.state.is_running() {
            return Err(LifecycleError::AlreadyRunning);
        }
        if self.state.is_transitioning() {
            return Err(LifecycleError::TransitionInFlight {
                requested: "start",
                in_flight: self.state_name(),
            });
        }
        if !self.state.can_start() {
            return Err(LifecycleError::AlreadyRunning);
        }
        // The single-instance decision happens *before* any state changes, so a
        // refusal leaves the daemon exactly as it was.
        self.components
            .instance
            .acquire(true, self.state.is_running())?;
        // The workspace is created here rather than in `compose`, because `compose` is
        // required to touch nothing at all -- a composed-but-never-started daemon must
        // leave no trace, and a directory it created would be one. A failure is logged
        // and not fatal: the sandbox binds the path whether or not it exists, so the
        // capability's own write is what fails first, and refusing to start a daemon
        // because an optional capability cannot write would be worse than the reverse.
        if let Err(e) = self.components.paths.ensure_workspace() {
            tracing::warn!(
                "could not create the capability workspace at {}: {e}",
                self.components.paths.workspace().display()
            );
        }
        self.state = LifecycleState::Running;
        self.started_with = Some(RequestId::new("daemon-start"));
        Ok(())
    }

    /// Stops the daemon.
    ///
    /// # Errors
    ///
    /// [`LifecycleError::NotRunning`] when it was never started, or
    /// [`LifecycleError::TransitionInFlight`] while a transition is in progress.
    pub fn stop(&mut self) -> Result<(), LifecycleError> {
        if self.state.is_transitioning() {
            return Err(LifecycleError::TransitionInFlight {
                requested: "stop",
                in_flight: self.state_name(),
            });
        }
        if !self.state.can_stop() {
            return Err(LifecycleError::NotRunning);
        }
        self.state = LifecycleState::Stopped;
        self.started_with = None;
        Ok(())
    }

    /// Marks the daemon failed, from any state.
    pub fn fail(&mut self) {
        self.state = LifecycleState::Failed;
    }

    /// The request id from the last start, if it started.
    #[must_use]
    pub fn started_with(&self) -> Option<&RequestId> {
        self.started_with.as_ref()
    }

    /// Whether the store could be opened at the configured path.
    ///
    /// # Errors
    ///
    /// [`LifecycleError::Store`] if not. Present so `doctor` can report a real
    /// diagnosis; Phase 1 does not call it during `compose`.
    pub fn probe_store(&self) -> Result<Store, LifecycleError> {
        Store::open(
            &self.components.paths.database,
            true,
            &self.components.identity,
        )
        .map_err(|e| LifecycleError::Store(e.to_string()))
    }

    fn state_name(&self) -> &'static str {
        match self.state {
            LifecycleState::Starting => "start",
            LifecycleState::Stopping => "stop",
            _ => "transition",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A state root unique to this process *and* this call.
    ///
    /// One fixed path for every test in this binary meant two tests running in parallel
    /// shared it, and whichever created the directory first made the other's
    /// "compose created nothing" assertion fail. That is a test-isolation bug rather than a
    /// product bug, and it was firing roughly one run in five.
    fn paths() -> Paths {
        use std::sync::atomic::{AtomicU32, Ordering};
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        Paths::under(
            std::env::temp_dir().join(format!("orxnud-daemon-test-{}-{n}", std::process::id())),
        )
    }

    fn daemon() -> Daemon {
        Daemon::compose(PreparedPaths::unchecked(paths()))
    }

    #[test]
    fn a_composed_daemon_has_opened_nothing() {
        // Nothing exists on disk: `compose` must not create the state root, the
        // database, or the lock.
        let p = paths();
        let root = p.root.clone();
        let _ = std::fs::remove_dir_all(&root);
        let d = Daemon::compose(PreparedPaths::unchecked(p.clone()));
        assert_eq!(d.state(), LifecycleState::Created);
        assert!(!root.exists(), "compose created {}", root.display());
        assert!(!p.database.exists());
        assert!(!p.instance_lock.exists());
    }

    #[test]
    fn exactly_the_shipped_capabilities_are_enabled() {
        // Was "phase one enables no capabilities". That was true and is now false on
        // purpose: this build ships `text/word-count`. What replaces it is the stronger
        // claim — the set of enabled capabilities is *exactly* the shipped set, not a
        // superset — because "at least one" would not catch a stray registration.
        let d = daemon();
        // Not a count: the *set*. "Two" would pass just as happily for two accidental
        // registrations, and the claim being protected is that nothing is enabled
        // beyond what this build deliberately ships.
        let shipped: Vec<String> = vec![
            orxnud_capability::text::WORD_COUNT_ID.to_owned(),
            orxnud_capability::write_text::WRITE_TEXT_ID.to_owned(),
            orxnud_capability::read_text::READ_TEXT_ID.to_owned(),
        ];
        let mut declared: Vec<String> =
            d.registry().ids().iter().map(ToString::to_string).collect();
        declared.sort();
        let mut expected = shipped.clone();
        expected.sort();
        assert_eq!(
            declared, expected,
            "the declared set must be exactly the shipped set"
        );
        assert_eq!(d.components().enabled_capabilities(), shipped.len());
        assert!(d.components().has_enabled_capabilities());
    }

    #[test]
    fn the_lifecycle_runs_created_running_stopped() {
        let mut d = daemon();
        assert_eq!(d.state(), LifecycleState::Created);
        d.start().expect("start");
        assert_eq!(d.state(), LifecycleState::Running);
        assert!(d.state().is_running());
        assert!(d.started_with().is_some());
        d.stop().expect("stop");
        assert_eq!(d.state(), LifecycleState::Stopped);
        assert!(d.started_with().is_none());
    }

    #[test]
    fn a_second_start_is_refused() {
        let mut d = daemon();
        d.start().expect("start");
        assert_eq!(
            d.start().expect_err("second start"),
            LifecycleError::AlreadyRunning
        );
        // The refusal left the state untouched.
        assert_eq!(d.state(), LifecycleState::Running);
    }

    #[test]
    fn stopping_a_daemon_that_never_started_is_refused() {
        let mut d = daemon();
        assert_eq!(
            d.stop().expect_err("never started"),
            LifecycleError::NotRunning
        );
        assert_eq!(d.state(), LifecycleState::Created);
    }

    #[test]
    fn a_failed_daemon_can_still_be_stopped() {
        // A failure must be stoppable, or a crash would leave no clean path out.
        let mut d = daemon();
        d.start().expect("start");
        d.fail();
        assert_eq!(d.state(), LifecycleState::Failed);
        d.stop().expect("stop from failed");
        assert_eq!(d.state(), LifecycleState::Stopped);
    }

    #[test]
    fn a_stopped_daemon_can_start_again() {
        let mut d = daemon();
        d.start().expect("start");
        d.stop().expect("stop");
        d.start().expect("restart");
        assert_eq!(d.state(), LifecycleState::Running);
    }

    #[test]
    fn a_transition_in_flight_refuses_a_second_request() {
        // Reaching the intermediate states directly is the only way to test this
        // without a real async start; the point is that the state machine knows
        // they are not quiescent.
        for busy in [LifecycleState::Starting, LifecycleState::Stopping] {
            let mut d = daemon();
            d.state = busy;
            let err = d.start().expect_err("start while busy");
            assert!(
                matches!(err, LifecycleError::TransitionInFlight { .. }),
                "{err:?}"
            );
            let err = d.stop().expect_err("stop while busy");
            assert!(
                matches!(err, LifecycleError::TransitionInFlight { .. }),
                "{err:?}"
            );
        }
    }

    #[test]
    fn a_live_lock_holder_blocks_a_start() {
        let holder = LockHolder {
            pid: 4242,
            at_ms: 1_000,
        };
        let lock = InstanceLock::at("/tmp/orxnud.lock").held_by(holder);
        let err = lock.acquire(true, false).expect_err("must refuse");
        assert_eq!(err, LifecycleError::AlreadyRunningElsewhere { pid: 4242 });
    }

    #[test]
    fn a_dead_lock_holder_is_stale_and_does_not_block() {
        // Otherwise one crash would require manual cleanup forever.
        let holder = LockHolder {
            pid: 4242,
            at_ms: 1_000,
        };
        let lock = InstanceLock::at("/tmp/orxnud.lock").held_by(holder);
        assert!(
            lock.acquire(false, true).is_ok(),
            "a dead holder must not block"
        );
    }

    #[test]
    fn an_unheld_lock_never_blocks() {
        let lock = InstanceLock::at("/tmp/orxnud.lock");
        assert!(lock.holder().is_none());
        assert!(lock.acquire(false, false).is_ok());
        assert!(lock.acquire(true, true).is_ok());
    }

    #[test]
    fn the_stale_decision_distinguishes_a_dead_holder_from_a_live_one() {
        let holder = LockHolder { pid: 1, at_ms: 0 };
        // Alive: never yields.
        assert!(!holder.should_yield_to(true, true));
        assert!(!holder.should_yield_to(true, false));
        // Dead, and we are the instance asking: yield.
        assert!(holder.should_yield_to(false, true));
        // Dead, but we are not running, so this is not a stale-lock situation.
        assert!(!holder.should_yield_to(false, false));
    }

    #[test]
    fn every_path_is_derived_from_the_root() {
        let p = Paths::under("/var/lib/orxnud");
        assert_eq!(p.database, std::path::Path::new("/var/lib/orxnud/state.db"));
        assert_eq!(p.audit, std::path::Path::new("/var/lib/orxnud/audit.log"));
        assert_eq!(
            p.instance_lock,
            std::path::Path::new("/var/lib/orxnud/daemon.lock")
        );
        assert_eq!(p.log, std::path::Path::new("/var/lib/orxnud/daemon.log"));
        // Everything the daemon would touch lives under one root, which is what
        // makes the uninstall path complete.
        for path in p.all() {
            assert!(
                path.starts_with("/var/lib/orxnud"),
                "{path:?} escapes the root"
            );
        }
    }

    #[test]
    fn the_description_reports_the_enabled_capabilities() {
        let d = daemon();
        let text = d.describe();
        assert!(text.contains("capabilities enabled: 3"), "{text}");
        assert!(text.contains("config schema version: 1"), "{text}");
    }

    #[test]
    fn composition_authorises_nothing_on_its_own() {
        // Registration is not authorisation. A declaration and a grant make a
        // capability *reachable*, but nothing is authorised until a request arrives and
        // policy decides — so the audit chain is still empty after composition, and a
        // capability that had authorised itself at wiring time would show up here.
        let d = daemon();
        assert_eq!(
            d.policy().audit().len(),
            0,
            "composition must not authorise anything"
        );
    }

    // ------------------------------------------------------------------
    // Composition: the governed capability path
    //
    // These are the tests that stop `Daemon::compose` from regressing to the
    // Phase-1 shell dispatcher. Two mechanisms, deliberately:
    //
    // * **Compile time.** `Daemon::dispatcher` is declared to return
    //   `orxnud_capability::dispatch::Dispatcher`. The assertions below call
    //   `has_execution_backend` and `audit_len`, which the shell type does not
    //   have. Restoring the shell does not compile, so the regression cannot be
    //   reintroduced quietly.
    // * **Run time.** The assertions themselves run against a composed daemon,
    //   not against a separately constructed dispatcher, so they fail if
    //   composition stops wiring the backend even if the signature survives.
    // ------------------------------------------------------------------

    /// A secret store with nothing in it.
    ///
    /// The secret store is not what this test is about — `orxnud-capability`
    /// tests that thoroughly. It is here because the governed dispatcher is
    /// generic over `SecretsContract` and has no default, so *some* store must
    /// exist to lend one. Empty is the safe choice: a dispatch can never resolve
    /// a credential from it.
    struct NoSecrets;

    #[derive(Debug, thiserror::Error)]
    #[error("no secret store in the composition test")]
    struct NoSecretsError;

    impl SecretsContract for NoSecrets {
        type Error = NoSecretsError;

        fn get(
            &self,
            _reference: &orxnud_domain::platform::SecretRef,
        ) -> Result<orxnud_domain::platform::SecretLookup, Self::Error> {
            Ok(orxnud_domain::platform::SecretLookup::Absent)
        }

        fn set(
            &self,
            _reference: &orxnud_domain::platform::SecretRef,
            _value: &str,
        ) -> Result<(), Self::Error> {
            Err(NoSecretsError)
        }

        fn delete(
            &self,
            _reference: &orxnud_domain::platform::SecretRef,
        ) -> Result<(), Self::Error> {
            Err(NoSecretsError)
        }

        fn is_available(&self) -> bool {
            false
        }
    }

    #[test]
    fn composition_installs_a_governed_dispatcher_with_an_execution_backend() {
        let mut d = daemon();
        let secrets = NoSecrets;

        // The governed dispatcher, borrowed from the composition root. Nothing here
        // constructs a dispatcher independently: every field it carries came out of
        // `Daemon::compose`.
        let governed = d.dispatcher(&secrets);

        assert!(
            governed.has_execution_backend(),
            "a composed daemon must install the execution backend, or a Tier-1 \
             capability would be refused for a reason the daemon chose"
        );
        assert_eq!(
            governed.audit_len(),
            0,
            "composition must not authorise anything"
        );
        // The governed dispatcher reads the *same* engine the daemon holds, which is
        // what makes the single-writer guarantee mean anything.
        assert_eq!(governed.audit_len(), d.audit_len());
    }

    #[test]
    fn composition_wires_a_backend_without_inventing_a_capability() {
        let d = daemon();
        assert!(
            d.dispatch_wiring().has_execution_backend(),
            "compose must install a backend"
        );
        // One implementation *per capability*, not one capability. The property is that
        // no id resolves ambiguously, so it is asserted as a set membership below and
        // the count is only the size of that set.
        assert_eq!(
            d.dispatch_wiring().bundle_count(),
            d.registry().ids().len(),
            "every declared capability needs an implementation, or a dispatch that \
             policy permits cannot run"
        );
        // Declaration and implementation must agree, or the two failure modes are a
        // capability policy allows that cannot run, and one that can run but policy has
        // never heard of. Neither is detectable from either list alone.
        let mut declared: Vec<String> =
            d.registry().ids().iter().map(ToString::to_string).collect();
        declared.sort();
        assert_eq!(
            declared,
            vec![
                "filesystem/read-text".to_owned(),
                "filesystem/write-text".to_owned(),
                "text/word-count".to_owned()
            ]
        );
        // What is being proven here is the *wiring*, not the backend's behaviour:
        // `orxnud-capability`'s suite is what proves `SandboxExecutionBackend`
        // refuses on a host with no sandbox. A deliberately-refusing stub would also
        // satisfy `has_execution_backend`, so this test does not claim more than it
        // establishes — that `compose` installs the backend named in its source, and
        // that the shipped capability needs no ceiling to be constructible.
    }

    #[test]
    fn one_composed_dispatcher_at_a_time_and_the_daemon_is_unchanged() {
        // The single-writer invariant. `dispatcher` takes `&mut self`, so a second
        // governed dispatcher cannot coexist with the first — that is the V-41
        // guarantee expressed as a type rather than a convention. What is checkable
        // at runtime is the consequence: lending one changes no daemon state, and a
        // new one is available once the previous is dropped.
        let mut d = daemon();
        let secrets = NoSecrets;
        let before = d.state();
        {
            let governed = d.dispatcher(&secrets);
            assert!(governed.has_execution_backend());
        }
        assert_eq!(d.state(), before, "lending a dispatcher changed the daemon");
        let second = d.dispatcher(&secrets);
        assert!(second.has_execution_backend());
    }

    #[test]
    fn the_dispatcher_debug_reports_the_wiring_without_printing_a_trait_object() {
        // `Arc<dyn ExecutionBackend>` has no `Debug`, so `DispatchWiring` writes its
        // own. A daemon log therefore gets the counts and the word "installed", not
        // whatever a backend's `Debug` happened to expose.
        let d = daemon();
        let text = format!("{:?}", d.dispatch_wiring());
        // The count, not the identity: this test is about the Debug shape, and the
        // bundle count itself is asserted in the composition test above.
        assert!(text.contains("bundles: 3"), "{text}");
        assert!(text.contains("execution_backend: \"installed\""), "{text}");
    }

    #[test]
    fn lifecycle_states_report_what_they_allow() {
        assert!(LifecycleState::Created.can_start());
        assert!(!LifecycleState::Created.can_stop());
        assert!(LifecycleState::Running.can_stop());
        assert!(!LifecycleState::Running.can_start());
        assert!(LifecycleState::Starting.is_transitioning());
        assert!(LifecycleState::Stopping.is_transitioning());
        assert!(!LifecycleState::Running.is_transitioning());
        assert_eq!(LifecycleState::Running.to_string(), "running");
    }
}

#[cfg(test)]
mod argv_payload_tests {
    use super::*;

    /// The shipped daemon permits nothing that would expose an `argv` payload.
    ///
    /// The property that matters, stated where it can be checked: whatever the
    /// configuration, a composed daemon refuses every bundle that declares a payload.
    /// Before the exception was withdrawn this test would have been able to pass with a
    /// config key present and unset, so it is paired with the source guard below.
    #[test]
    fn a_composed_daemon_permits_no_argv_payload() {
        // A deliberately invalid root, composed through the test escape hatch: this test is
        // about what a composed daemon permits, not about a paths layout, and a root that
        // does not exist on disk is the point of the fixture.
        let d = Daemon::compose(PreparedPaths::unchecked(Paths::under(
            std::path::Path::new("/nonexistent-workspace"),
        )));
        let exposed = d
            .components()
            .dispatch
            .argv_payload_exposure(&std::collections::BTreeSet::new());
        for e in &exposed {
            assert!(
                !e.permitted,
                "{} is exposed and reported as permitted on a shipped daemon",
                e.id
            );
        }
    }

    /// **No configuration key and no environment variable can grant the exception.**
    ///
    /// A source-level guard, because a behavioural test cannot catch the reintroduction
    /// of a switch: an unused key permits nothing, so every behavioural assertion stays
    /// green while the bypass quietly comes back. This is the same shape as the
    /// compile-time source checks the sandbox crate already uses, and it is the only
    /// assertion that fails on the *code* rather than on its effect.
    ///
    /// If S-17 lands and this becomes wrong, delete it deliberately — do not quietly
    /// widen it — because its existence is the decision.
    #[test]
    fn no_configuration_key_or_environment_variable_can_permit_an_argv_payload() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let sources = [
            root.join("src"),
            root.parent()
                .expect("crates dir")
                .join("orxnud-capability/src"),
        ];
        let forbidden = [
            "ORXNUD_PERMIT_ARGV_PAYLOAD",
            "permit_argv_payload_capabilities",
        ];
        let mut checked = 0usize;
        for dir in sources {
            let Ok(entries) = std::fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let p = entry.path();
                if p.extension().is_none_or(|e| e != "rs") {
                    continue;
                }
                let text = std::fs::read_to_string(&p).expect("source is readable");
                // This file names the identifiers in order to forbid them.
                // This file names the identifiers in order to forbid them.
                if p == root.join("src/lib.rs") {
                    continue;
                }
                for needle in forbidden {
                    assert!(
                        !text.contains(needle),
                        "{} reintroduces `{needle}`. The argv-payload exception is not \
                         reachable from configuration by decision (docs/12 V-67, R-1); \
                         see the note above.",
                        p.display()
                    );
                }
                checked += 1;
            }
        }
        assert!(
            checked > 5,
            "the source guard found only {checked} files; it is not looking at the tree \
             it thinks it is"
        );
    }

    /// The one ambient route to the exception is compiled out of release builds.
    ///
    /// `--permit-argv-payload-exposure-for-tests` exists so the suites that spawn the
    /// real binary can measure the governed path. It is gated on
    /// `cfg(debug_assertions)`, so a shipped release binary rejects it as an unrecognised
    /// argument and a daemon a user installs has **no** way to permit an argv payload:
    /// no config key, no environment variable, no flag.
    ///
    /// Pinned by reading the source, because the property is a property of the *build*:
    /// a debug test binary cannot observe its own absence, and the release profile is
    /// too expensive to build inside the suite.
    #[test]
    fn the_test_flag_is_compiled_out_of_release_builds() {
        let src = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/main.rs"),
        )
        .expect("main.rs is readable");
        let arm = src
            .lines()
            .position(|l| l.contains("\"--permit-argv-payload-exposure-for-tests\""))
            .expect("the test flag exists");
        // The attribute must be the line immediately above, or within the few lines of
        // the comment that precedes the arm.
        let window: String = src
            .lines()
            .skip(arm.saturating_sub(12))
            .take(12)
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            window.contains("#[cfg(debug_assertions)]"),
            "the test flag must be gated on debug_assertions, or a release binary gains \
             a route to permit an argv payload; the 12 lines before it are:\n{window}"
        );
    }

    /// The credential-file flag is compiled out of release builds, too.
    ///
    /// `--provider-credential-file` names a file the daemon reads the provider
    /// credential from. It exists so a suite can run the real binary with a
    /// synthetic credential instead of the developer's own, and it is gated on
    /// `cfg(debug_assertions)` for the same reason the argv-payload flag is: a
    /// shipped binary must have no route to a credential that is not the one in
    /// the platform store.
    #[test]
    fn the_credential_file_flag_is_compiled_out_of_release_builds() {
        let src = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/main.rs"),
        )
        .expect("main.rs is readable");
        let arm = src
            .lines()
            .position(|l| l.contains("\"--provider-credential-file\""))
            .expect("the credential file flag exists");
        let window: String = src
            .lines()
            .skip(arm.saturating_sub(12))
            .take(12)
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            window.contains("#[cfg(debug_assertions)]"),
            "the credential file flag must be gated on debug_assertions, or a release \
             binary gains a route to a credential outside the platform store; the 12 \
             lines before it are:\n{window}"
        );
    }
}

#[cfg(test)]
mod mount_overlap_tests {
    use super::*;

    /// A granted path beneath a host-backed mount is an overlap, in every spelling.
    ///
    /// # Why this is tested without root
    ///
    /// The rule is a property of two path sets, so it is exercised directly against the
    /// real mount sets. An earlier integration test built a directory beneath `/usr`,
    /// which only root can do, so on an ordinary run it skipped and reported `ok` — a
    /// green result that proved nothing about the rule. Here the assertion always runs.
    ///
    /// The cases are the ones that separate a component-aware comparison from a prefix
    /// test, which is the only real risk in this rule.
    #[test]
    fn a_granted_path_beneath_a_host_backed_mount_is_an_overlap() {
        let (mounted, kind) = mount_overlap(std::path::Path::new("/usr/orxnud"))
            .expect("/usr/orxnud is beneath the /usr bind and must be reported");
        assert_eq!(kind, "host-backed");
        assert_eq!(mounted, std::path::PathBuf::from("/usr"));

        // One level deeper, and also beneath `/bin` on a merged-`/usr` host, where
        // `/bin` resolves to `/usr/bin`. Both spellings have to catch it, which is why
        // the destination set carries canonical forms as well as literal ones.
        let (mounted, kind) = mount_overlap(std::path::Path::new("/usr/bin/orxnud"))
            .expect("/usr/bin/orxnud is beneath a host-backed mount and must be reported");
        assert_eq!(kind, "host-backed");
        assert!(
            orxnud_platform_fs::is_within(std::path::Path::new("/usr/bin/orxnud"), &mounted),
            "the reported mount must actually contain the granted path; got {mounted:?}"
        );

        for path in ["/sbin/orxnud", "/lib/orxnud", "/lib64/orxnud"] {
            assert!(
                mount_overlap(std::path::Path::new(path)).is_some(),
                "{path} is beneath a host-backed mount and must be reported as an overlap"
            );
        }
    }

    /// A path that merely shares a prefix with a mount is not an overlap.
    ///
    /// `/usr-local/orxnud` is not beneath `/usr`. Refusing it would break an ordinary
    /// install for no security gain, so this half of the rule is asserted next to the
    /// other rather than left to inference.
    #[test]
    fn a_path_sharing_a_prefix_with_a_mount_is_not_an_overlap() {
        for path in ["/usr-local/orxnud", "/usrx/orxnud", "/library/orxnud"] {
            assert!(
                mount_overlap(std::path::Path::new(path)).is_none(),
                "{path} only shares a prefix with a mount and must not be reported as an \
                 overlap; got {:?}",
                mount_overlap(std::path::Path::new(path))
            );
        }
    }

    /// A path beneath a destination the sandbox builds itself is an overlap too.
    ///
    /// `/proc` and `/dev` are created inside the sandbox root, so a workspace there would
    /// be masked by them later — a namespace collision rather than an escape, but still a
    /// refused destination. The kind is asserted so the two cannot be conflated.
    #[test]
    fn a_path_beneath_a_sandbox_created_destination_is_an_overlap() {
        for (path, expected) in [("/proc/orxnud", "/proc"), ("/dev/orxnud", "/dev")] {
            let (mounted, kind) = mount_overlap(std::path::Path::new(path))
                .unwrap_or_else(|| panic!("{path} must be reported as an overlap"));
            assert_eq!(mounted, std::path::PathBuf::from(expected));
            assert_eq!(kind, "sandbox-created");
        }

        // `/tmp` is a fresh empty tmpfs mounted *before* any grant, so it cannot carry a
        // pre-existing symlink and is deliberately not a destination. Asserting its
        // absence keeps a future helpful addition from being silent.
        assert!(
            mount_overlap(std::path::Path::new("/tmp/orxnud")).is_none(),
            "/tmp is a fresh empty tmpfs and must not be reported as an overlap"
        );
    }

    /// An ordinary state root overlaps nothing.
    ///
    /// Without this, every assertion above would pass just as well if the function
    /// rejected everything.
    #[test]
    fn an_ordinary_state_root_overlaps_nothing() {
        let overlap = mount_overlap(std::path::Path::new(
            "/home/rayees/.local/state/orxnud/workspace",
        ));
        assert!(
            overlap.is_none(),
            "the default state root must not overlap any mount; got {overlap:?}"
        );
    }
}
