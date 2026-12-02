//! Advisory operating-system file locks for daemon installation ownership.
//!
//! The unsafe syscall is confined to this platform crate. Callers get a safe function
//! over an already-open descriptor; the lock belongs to the open file description, not
//! to a pathname or a stored pid.

use std::fs::File;
use std::io;

/// The result of attempting an exclusive, nonblocking advisory lock.
#[derive(Debug, thiserror::Error)]
pub enum LockError {
    /// Another process holds the lock on this file object.
    #[error("the file is already locked by another process")]
    AlreadyHeld,
    /// An I/O or platform failure other than contention.
    #[error("the lock could not be acquired: {0}")]
    Unavailable(#[source] io::Error),
    /// This platform has no supported advisory lock for this operation.
    #[error("exclusive advisory locks are not supported on this platform")]
    Unsupported,
}

/// Try to take an exclusive, nonblocking advisory lock on `file`.
///
/// The lock is released when the descriptor is closed, including by process exit. It
/// is advisory: every participant must call this function to get exclusion.
#[cfg(unix)]
#[allow(unsafe_code)]
pub fn try_lock_exclusive(file: &File) -> Result<(), LockError> {
    use std::os::fd::AsRawFd;

    // SAFETY: `file` is a live descriptor owned by the caller for this call. flock
    // takes only that descriptor and flags; there are no pointers or lifetimes to
    // uphold, and the lock is released by the kernel on close or process death.
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc == 0 {
        return Ok(());
    }
    let err = io::Error::last_os_error();
    if err.raw_os_error() == Some(libc::EWOULDBLOCK) {
        return Err(LockError::AlreadyHeld);
    }
    Err(LockError::Unavailable(err))
}

/// Non-Unix builds preserve the rest of the workspace but cannot take this lock.
#[cfg(not(unix))]
pub fn try_lock_exclusive(_file: &File) -> Result<(), LockError> {
    Err(LockError::Unsupported)
}

/// Why an installation lock could not be acquired.
#[derive(Debug, thiserror::Error)]
pub enum InstallationLockError {
    /// Another live process holds the lock on this installation's file.
    #[error("the installation is already owned: {0}")]
    AlreadyOwned(std::path::PathBuf),
    /// The lock path is not a regular file, or is a symlink.
    #[error("the installation lock is not a regular file: {0}")]
    NotRegular(std::path::PathBuf),
    /// An I/O, permission or platform failure unrelated to contention.
    #[error("the installation lock is unavailable at {path}: {source}")]
    Unavailable {
        /// The lock path that could not be used.
        path: std::path::PathBuf,
        /// The underlying platform error.
        #[source]
        source: io::Error,
    },
    /// This platform has no supported installation ownership mechanism.
    #[error("installation ownership is not supported on this platform")]
    Unsupported,
}

/// Acquire exclusive, nonblocking ownership of the installation at `root`.
///
/// Platform operations (symlink refusal, close-on-exec, permissions and the
/// advisory lock itself) are confined to this platform crate. The returned file
/// is the lock object: the descriptor must be kept open for the owner's lifetime.
pub fn acquire_installation_lock(root: &std::path::Path) -> Result<File, InstallationLockError> {
    let path = root.join(crate::instance_lock::LOCK_FILE_NAME);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;

        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .mode(0o600)
            .open(&path)
            .map_err(|source| InstallationLockError::Unavailable {
                path: path.clone(),
                source,
            })?;
        if !file
            .metadata()
            .map_err(|source| InstallationLockError::Unavailable {
                path: path.clone(),
                source,
            })?
            .is_file()
        {
            return Err(InstallationLockError::NotRegular(path));
        }
        match try_lock_exclusive(&file) {
            Ok(()) => Ok(file),
            Err(LockError::AlreadyHeld) => Err(InstallationLockError::AlreadyOwned(path)),
            Err(LockError::Unavailable(source)) => {
                Err(InstallationLockError::Unavailable { path, source })
            }
            Err(LockError::Unsupported) => Err(InstallationLockError::Unsupported),
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (root, path);
        Err(InstallationLockError::Unsupported)
    }
}

/// The one lock-file name, derived exclusively from the canonical state root.
pub const LOCK_FILE_NAME: &str = "daemon.lock";
