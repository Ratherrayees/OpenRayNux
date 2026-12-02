//! Per-attempt process control for one sandbox execution.
//!
//! One `AttemptControl` belongs to exactly one execution attempt. It carries its own
//! cancellation state, a launch gate, and the identity of the process scope actually
//! spawned for that attempt. Nothing here is global, and nothing can be reused for a
//! later attempt: the registry in the daemon keys control objects by the full immutable
//! execution identity, and this module never signals a process whose recorded identity
//! cannot be re-verified.
//!
//! The launch gate is held closed until the parent has registered the control object.
//! `BwrapRunner::run_with_control` waits on it *before* spawning, so no capability
//! process exists — let alone executes — until registration has completed.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Condvar, Mutex};

/// The OS identity of one spawned process scope.
///
/// A bare pid is not enough: the pid may be reused after exit. On Linux the process
/// start ticks from `/proc/<pid>/stat` are captured with the pid and re-checked before
/// any signal is sent, so a stale control cannot hit an unrelated process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessScope {
    /// The leader pid.
    pub pid: u32,
    /// Field 22 of `/proc/<pid>/stat`: start time in clock ticks since boot.
    ///
    /// `None` on platforms or kernels where the identity cannot be read; a scope with
    /// no start identity is never used as a signal target.
    pub start_ticks: Option<u64>,
    /// The dedicated cgroup path, when one was created for this execution.
    pub cgroup: Option<std::path::PathBuf>,
}

impl ProcessScope {
    /// Reads the leader's process identity. Returns `None` if it disappeared between
    /// spawn and observation, which must be reported as uncertain rather than guessed.
    #[cfg(target_os = "linux")]
    #[must_use]
    pub fn observe(pid: u32, cgroup: Option<std::path::PathBuf>) -> Option<Self> {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        // Field 2 is the comm in parentheses and may contain spaces or ')'. The start
        // time is field 22 overall, i.e. field 20 after the final ')'.
        let after_comm = stat.rfind(')')? + 2;
        let fields: Vec<&str> = stat[after_comm..].split_whitespace().collect();
        let start_ticks = fields.get(19)?.parse::<u64>().ok();
        Some(Self {
            pid,
            start_ticks,
            cgroup,
        })
    }

    /// Non-Linux builds do not observe a Linux process scope.
    #[cfg(not(target_os = "linux"))]
    #[must_use]
    pub fn observe(_pid: u32, _cgroup: Option<std::path::PathBuf>) -> Option<Self> {
        None
    }

    /// Whether this scope still names the same process it did when observed.
    #[cfg(target_os = "linux")]
    #[must_use]
    pub fn is_still_this_process(&self) -> bool {
        match Self::observe(self.pid, self.cgroup.clone()) {
            Some(current) => match (self.start_ticks, current.start_ticks) {
                (Some(expected), Some(actual)) => expected == actual,
                // Without a start identity a stale pid cannot be ruled out, so it is
                // never safe to signal.
                _ => false,
            },
            None => false,
        }
    }

    /// Non-Linux builds never establish process identity.
    #[cfg(not(target_os = "linux"))]
    #[must_use]
    pub fn is_still_this_process(&self) -> bool {
        false
    }
}

#[derive(Debug, Default)]
struct Gate {
    released: Mutex<bool>,
    wake: Condvar,
}

impl Gate {
    fn wait_until_released(&self) {
        let mut released = self.released.lock().expect("gate poisoned");
        while !*released {
            released = self.wake.wait(released).expect("gate poisoned");
        }
    }

    fn release(&self) {
        let mut released = self.released.lock().expect("gate poisoned");
        *released = true;
        drop(released);
        self.wake.notify_all();
    }
}

/// Control state for exactly one attempt.
///
/// Not `Clone`: a control object has one owner, the registry entry for its attempt.
#[derive(Debug, Default)]
struct ChildGate {
    /// The path of the child-visible gate file, armed by the runner before spawn.
    path: Option<PathBuf>,
    /// Whether the child has been released to execute the capability.
    released: bool,
    /// A cancellation that arrived before release must win, never be lost.
    cancelled: bool,
}

/// Control state for exactly one attempt.
#[derive(Debug)]
pub struct AttemptControl {
    cancel: std::sync::Arc<AtomicBool>,
    gate: std::sync::Arc<Gate>,
    scope: Mutex<Option<ProcessScope>>,
    child_gate: Mutex<ChildGate>,
    /// Narrow test seam: makes the next process-scope registration fail so the
    /// registration-failure cleanup path can be exercised with a real child.
    #[cfg(all(test, target_os = "linux"))]
    fail_next_registration: AtomicBool,
    /// Narrow test seam: holds the child gate closed even when the runner requests
    /// release, so a test can observe the pre-release state deterministically.
    #[cfg(all(test, target_os = "linux"))]
    hold_release: AtomicBool,
}

impl AttemptControl {
    /// A fresh, unreleased control for one attempt.
    #[must_use]
    pub fn new() -> Self {
        Self {
            cancel: std::sync::Arc::new(AtomicBool::new(false)),
            gate: std::sync::Arc::new(Gate::default()),
            scope: Mutex::new(None),
            child_gate: Mutex::new(ChildGate::default()),
            #[cfg(all(test, target_os = "linux"))]
            fail_next_registration: AtomicBool::new(false),
            #[cfg(all(test, target_os = "linux"))]
            hold_release: AtomicBool::new(false),
        }
    }

    /// The flag shared with this attempt's runner.
    #[must_use]
    pub(crate) fn cancel_flag(&self) -> std::sync::Arc<AtomicBool> {
        std::sync::Arc::clone(&self.cancel)
    }

    /// Request best-effort termination of this attempt's process scope.
    ///
    /// A cancellation that arrives before the child-side gate is released is recorded in
    /// the same state that release checks, so it can never be lost by a concurrent
    /// release. The child is never allowed to execute after cancellation.
    pub fn request_cancel(&self) {
        self.cancel.store(true, Ordering::SeqCst);
        if let Ok(mut gate) = self.child_gate.lock() {
            gate.cancelled = true;
        }
    }

    /// Whether a termination has been requested for this attempt.
    #[must_use]
    pub fn cancel_requested(&self) -> bool {
        self.cancel.load(Ordering::SeqCst)
    }

    /// Block until the parent has registered and released this control.
    pub(crate) fn wait_until_released(&self) {
        self.gate.wait_until_released();
    }

    /// Open the launch gate. Called only after registry insertion succeeds.
    pub fn release(&self) {
        self.gate.release();
    }

    /// Arm the child-visible gate. Called by the runner before spawning, with a private
    /// path the launcher can observe but the capability cannot choose.
    pub(crate) fn arm_child_gate(&self, path: PathBuf) {
        let mut gate = self.child_gate.lock().expect("child gate poisoned");
        gate.path = Some(path);
        gate.released = false;
    }

    /// Release the child-side gate after the actual process scope has been registered.
    ///
    /// Returns `false` when a cancellation arrived first: the caller must then kill and
    /// reap the gated child without ever allowing capability execution.
    pub(crate) fn release_child_gate(&self) -> bool {
        let mut gate = self.child_gate.lock().expect("child gate poisoned");
        if gate.cancelled || self.cancel.load(Ordering::SeqCst) {
            return false;
        }
        #[cfg(all(test, target_os = "linux"))]
        if self.hold_release.load(Ordering::SeqCst) {
            // The runner believes it released, but the child stays gated. A test uses
            // `permit_child_release_for_test` to finish the handshake.
            return true;
        }
        if let Some(path) = gate.path.as_deref() {
            // The child polls for existence. Creating the file is the single release
            // event; it happens only after scope registration, under this lock.
            if std::fs::write(path, b"1").is_err() {
                return false;
            }
        }
        gate.released = true;
        true
    }

    /// The child-side gate path armed by the runner, for test observation only.
    #[must_use]
    pub fn child_gate_path(&self) -> Option<PathBuf> {
        self.child_gate
            .lock()
            .expect("child gate poisoned")
            .path
            .clone()
    }

    /// Whether the child-side gate has been released.
    #[must_use]
    pub fn child_released(&self) -> bool {
        self.child_gate
            .lock()
            .expect("child gate poisoned")
            .released
    }

    /// Record the process scope after a successful spawn.
    ///
    /// Returns `false` when no scope was registered. The caller must then abort the
    /// launch without releasing the child-side gate.
    pub(crate) fn register_scope(&self, scope: ProcessScope) -> bool {
        #[cfg(all(test, target_os = "linux"))]
        if self.fail_next_registration.swap(false, Ordering::SeqCst) {
            return false;
        }
        *self.scope.lock().expect("scope poisoned") = Some(scope);
        true
    }

    /// Force the next registration to fail. Test-only seam, not present in production.
    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn fail_next_registration_for_test(&self) {
        self.fail_next_registration.store(true, Ordering::SeqCst);
    }

    /// Hold the child gate closed after the runner requests release. Test-only.
    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn hold_child_release_for_test(&self) {
        self.hold_release.store(true, Ordering::SeqCst);
    }

    /// Finish a held release by creating the gate file. Test-only.
    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn permit_child_release_for_test(&self) {
        self.hold_release.store(false, Ordering::SeqCst);
        let gate = self.child_gate.lock().expect("child gate poisoned");
        if let Some(path) = gate.path.as_deref() {
            let _ = std::fs::write(path, b"1");
        }
    }

    /// Whether a process scope is currently registered for this attempt.
    #[must_use]
    pub fn registration_succeeded(&self) -> bool {
        self.scope().is_some()
    }

    /// Cleanup shared by registration failure, pre-release claim loss and normal
    /// completion: cancel, drop the recorded scope and remove the gate resource.
    pub fn abort_launch(&self, gate_path: Option<&std::path::Path>) {
        self.request_cancel();
        self.clear_scope();
        if let Some(path) = gate_path {
            let _ = std::fs::remove_file(path);
        }
    }

    /// Clear the process scope when the attempt's process has been reaped.
    pub fn clear_scope(&self) {
        *self.scope.lock().expect("scope poisoned") = None;
    }

    /// The recorded scope, if any.
    #[must_use]
    pub fn scope(&self) -> Option<ProcessScope> {
        self.scope.lock().expect("scope poisoned").clone()
    }

    /// Whether this control still identifies a live process scope that can be safely
    /// signalled. A stale pid or a missing start identity is never signalled.
    #[must_use]
    pub fn has_verifiable_scope(&self) -> bool {
        self.scope()
            .is_some_and(|scope| scope.is_still_this_process())
    }
}

impl Default for AttemptControl {
    fn default() -> Self {
        Self::new()
    }
}

/// One owned child process, with signal, status and reap serialized under a single lock.
///
/// This is the only process-ownership object used for termination. Signals go to the
/// owned `Child`, never to a numeric pid reconstructed from a `ProcessScope`, so a pid
/// cannot be reused between an identity check and a signal: while the `Child` is held
/// unreaped, the kernel keeps its pid reserved for that process.
#[derive(Debug)]
pub struct OwnedProcess {
    state: Mutex<OwnedProcessState>,
}

#[derive(Debug)]
struct OwnedProcessState {
    child: Option<std::process::Child>,
}

impl OwnedProcess {
    /// Take ownership of a spawned child.
    #[must_use]
    pub fn new(child: std::process::Child) -> Self {
        Self {
            state: Mutex::new(OwnedProcessState { child: Some(child) }),
        }
    }

    /// The owned process id, for scope registration only — never for signalling.
    #[must_use]
    pub fn id(&self) -> u32 {
        self.state
            .lock()
            .expect("owned process poisoned")
            .child
            .as_ref()
            .expect("child already reaped")
            .id()
    }

    /// Take the stdout pipe once, before the child is reaped.
    pub fn take_stdout(&self) -> Option<std::process::ChildStdout> {
        self.state
            .lock()
            .expect("owned process poisoned")
            .child
            .as_mut()
            .expect("child already reaped")
            .stdout
            .take()
    }

    /// Take the stderr pipe once, before the child is reaped.
    pub fn take_stderr(&self) -> Option<std::process::ChildStderr> {
        self.state
            .lock()
            .expect("owned process poisoned")
            .child
            .as_mut()
            .expect("child already reaped")
            .stderr
            .take()
    }

    /// Poll status under the same lock used by termination and reaping.
    pub fn try_wait(&self) -> std::io::Result<Option<std::process::ExitStatus>> {
        self.state
            .lock()
            .expect("owned process poisoned")
            .child
            .as_mut()
            .expect("child already reaped")
            .try_wait()
    }

    /// Request best-effort termination only while this owned process is still live.
    ///
    /// Returns `false` when the process has already exited, so a late cancellation can
    /// never send a signal to a possibly reused pid.
    pub fn terminate(&self) -> bool {
        let mut state = self.state.lock().expect("owned process poisoned");
        let Some(child) = state.child.as_mut() else {
            return false;
        };
        if matches!(child.try_wait(), Ok(Some(_))) {
            return false;
        }
        child.kill().is_ok()
    }

    /// Reap the owned child. After this call no further signal is possible.
    pub fn wait(&self) -> std::io::Result<std::process::ExitStatus> {
        let mut state = self.state.lock().expect("owned process poisoned");
        let mut child = state.child.take().expect("child already reaped");
        child.wait()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::sync::Arc;

    #[test]
    fn a_fresh_control_is_not_released_or_cancelled() {
        let control = AttemptControl::new();
        assert!(!control.cancel_requested());
        assert!(control.scope().is_none());
        assert!(!control.has_verifiable_scope());
    }

    #[test]
    fn release_is_idempotent_and_cancel_is_per_object() {
        let a = AttemptControl::new();
        let b = AttemptControl::new();
        a.release();
        a.release();
        a.request_cancel();
        assert!(a.cancel_requested());
        assert!(
            !b.cancel_requested(),
            "one attempt's cancel must not affect another"
        );
    }

    #[test]
    fn a_launcher_cannot_pass_the_gate_before_registration() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        let control = Arc::new(AttemptControl::new());
        let waiter = Arc::clone(&control);
        let passed = Arc::new(AtomicBool::new(false));
        let observed = Arc::clone(&passed);
        let handle = std::thread::spawn(move || {
            waiter.wait_until_released();
            observed.store(true, Ordering::SeqCst);
        });
        std::thread::sleep(std::time::Duration::from_millis(30));
        assert!(
            !passed.load(Ordering::SeqCst),
            "no capability may execute before registration opens the gate"
        );
        control.release();
        handle.join().expect("gate waiter joined");
        assert!(passed.load(Ordering::SeqCst));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_child_process_scope_is_verifiable_then_invalid_after_exit() {
        let mut child = std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg("exec sleep 30")
            .spawn()
            .expect("spawn a controlled child");
        let scope = ProcessScope::observe(child.id(), None).expect("observe the child");
        assert!(scope.is_still_this_process());
        let control = AttemptControl::new();
        control.register_scope(scope.clone());
        assert!(control.has_verifiable_scope());
        assert!(!control.cancel_requested());
        control.request_cancel();
        assert!(
            control.cancel_requested(),
            "termination is requested only on this attempt's control"
        );
        child.kill().expect("kill child");
        let _ = child.wait();
        assert!(
            !control.has_verifiable_scope(),
            "a reaped process must never be signalled again"
        );
        control.clear_scope();
        assert!(control.scope().is_none());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn an_owned_process_cannot_signal_after_it_is_reaped() {
        let raw = std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg("exec sleep 30")
            .spawn()
            .expect("spawn child");
        let scope = ProcessScope::observe(raw.id(), None).expect("observe child");
        let owned = OwnedProcess::new(raw);
        assert!(owned.terminate(), "a live owned process is signallable");
        let _ = owned.wait();
        assert!(
            !owned.terminate(),
            "a reaped process must never receive a late signal"
        );
        assert!(!scope.is_still_this_process());
    }

    #[cfg(unix)]
    #[test]
    fn concurrent_termination_and_reap_remain_safe() {
        let raw = std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg("exec sleep 30")
            .spawn()
            .expect("spawn child");
        let owned = std::sync::Arc::new(OwnedProcess::new(raw));
        let contender = Arc::clone(&owned);
        let handle = std::thread::spawn(move || contender.terminate());
        // Both sides request termination; whichever wins owns the single signal.
        let _ = owned.terminate();
        std::thread::sleep(std::time::Duration::from_millis(50));
        let _ = owned.wait();
        let _ = handle.join().expect("contender joined");
        assert!(!owned.terminate(), "no signal may follow a completed reap");
    }

    #[test]
    fn two_attempt_controls_are_independent() {
        let a = AttemptControl::new();
        let b = AttemptControl::new();
        a.request_cancel();
        assert!(a.cancel_requested());
        assert!(!b.cancel_requested());
        assert!(!b.child_released());
        assert!(b.release_child_gate());
        assert!(b.child_released());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_reused_pid_with_a_different_start_time_is_refused() {
        let me = std::process::id();
        let scope = ProcessScope::observe(me, None).expect("own process is observable");
        assert!(scope.is_still_this_process());
        let forged = ProcessScope {
            pid: scope.pid,
            start_ticks: Some(scope.start_ticks.unwrap_or(0).wrapping_add(1)),
            cgroup: None,
        };
        assert!(
            !forged.is_still_this_process(),
            "a stale process identity must never be signalled"
        );
    }
}
