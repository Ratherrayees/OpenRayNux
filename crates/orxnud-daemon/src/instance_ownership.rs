//! Authoritative daemon ownership of one canonical installation.
//!
//! The lock is a kernel advisory lock on a persistent file under the canonical state
//! root. The lock object is the *open file description* held by this module's guard,
//! not the pathname and not a stored pid: two processes that open the same file contend
//! for the same lock, and the kernel releases it when the owning process exits.
//!
//! The lock file is never unlinked or replaced. A lock file left on disk after shutdown
//! is expected and normal; only an active kernel lock establishes ownership.

use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};

/// The one lock-file name, derived exclusively from the canonical state root.
pub const LOCK_FILE_NAME: &str = "daemon.lock";

/// The lock path for a canonical state root.
#[must_use]
pub fn lock_path_for_root(root: &Path) -> PathBuf {
    root.join(LOCK_FILE_NAME)
}

/// Why ownership could not be established.
#[derive(Debug, thiserror::Error)]
pub enum InstanceOwnershipError {
    /// Another live process holds the installation lock.
    #[error("installation already owned by another daemon: {0}")]
    AlreadyOwned(PathBuf),
    /// The lock path is not a regular file, or is a symlink.
    #[error("installation lock is not a regular file: {0}")]
    NotRegular(PathBuf),
    /// An I/O, permission, or platform failure unrelated to contention.
    #[error("installation lock unavailable at {path}: {source}")]
    Unavailable {
        /// The lock path.
        path: PathBuf,
        /// The underlying error.
        #[source]
        source: io::Error,
    },
    /// The platform has no supported exclusive advisory lock.
    #[error("installation ownership is not supported on this platform")]
    Unsupported,
}

/// A held, exclusive installation lock.
///
/// Not `Clone`: ownership must have exactly one holder for the daemon's lifetime.
///
/// The fields are intentionally never read on the hot path: the guard's purpose is to
/// keep the descriptor open and release the kernel lock on drop.
#[allow(dead_code)]
#[derive(Debug)]
pub struct InstanceOwnership {
    /// Kept open for the whole daemon lifetime. Dropping it releases the kernel lock.
    file: File,
    /// The path this guard was acquired through, for diagnostics.
    path: PathBuf,
}

impl InstanceOwnership {
    /// Acquire exclusive, nonblocking ownership of `root`'s installation.
    ///
    /// `root` must already be canonical and must already exist. The caller prepares it
    /// through `prepare_state_paths`/`ensure_state_root` before calling here.
    pub fn acquire(root: &Path) -> Result<Self, InstanceOwnershipError> {
        // All platform-specific work (symlink refusal, close-on-exec, permissions,
        // nonblocking kernel lock) lives in `orxnud-platform-fs`. The daemon only
        // classifies the result, so the platform boundary remains explicit.
        use orxnud_platform_fs::instance_lock::InstallationLockError;

        let path = lock_path_for_root(root);
        let file = orxnud_platform_fs::instance_lock::acquire_installation_lock(root).map_err(
            |error| match error {
                InstallationLockError::AlreadyOwned(path) => {
                    InstanceOwnershipError::AlreadyOwned(path)
                }
                InstallationLockError::NotRegular(path) => InstanceOwnershipError::NotRegular(path),
                InstallationLockError::Unavailable { path, source } => {
                    InstanceOwnershipError::Unavailable { path, source }
                }
                InstallationLockError::Unsupported => InstanceOwnershipError::Unsupported,
            },
        )?;
        Ok(Self { file, path })
    }

    /// The lock file this guard holds.
    ///
    /// The descriptor is intentionally kept open. There is no release method: the
    /// guard is dropped only when the daemon's shutdown path is complete.
    #[allow(dead_code)]
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_lock_path_is_derived_only_from_the_root() {
        let root = Path::new("/tmp/orxnud-installation");
        assert_eq!(
            lock_path_for_root(root),
            PathBuf::from("/tmp/orxnud-installation/daemon.lock")
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_held_lock_blocks_a_second_acquirer_in_the_same_process() {
        let root = {
            let base = std::env::temp_dir().join(format!(
                "orxnud-instance-lock-{}-same-process",
                std::process::id()
            ));
            let mut created = None;
            for attempt in 0..64u32 {
                let candidate = if attempt == 0 {
                    base.clone()
                } else {
                    std::path::PathBuf::from(format!("{}-{attempt:x}", base.display()))
                };
                #[allow(unused_mut)]
                // mutated only by the cfg(unix) mode() below; unused on Windows
                let mut builder = std::fs::DirBuilder::new();
                #[cfg(unix)]
                {
                    use std::os::unix::fs::DirBuilderExt;
                    builder.mode(0o700);
                }
                match builder.create(&candidate) {
                    Ok(()) => {
                        #[cfg(unix)]
                        {
                            use std::os::unix::fs::PermissionsExt;
                            let mode = std::fs::metadata(&candidate)
                                .expect("workspace metadata")
                                .permissions()
                                .mode()
                                & 0o777;
                            assert_eq!(
                                mode, 0o700,
                                "temp workspace must be private: {candidate:?}"
                            );
                        }
                        created = Some(candidate);
                        break;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                    Err(e) => panic!("create private temp dir {candidate:?}: {e}"),
                }
            }
            created.expect("could not create a unique private temp dir")
        };
        let first = InstanceOwnership::acquire(&root).expect("first owner");
        assert!(first.path().ends_with("daemon.lock"));
        assert!(matches!(
            InstanceOwnership::acquire(&root),
            Err(InstanceOwnershipError::AlreadyOwned(_))
        ));
        assert!(
            root.join("daemon.lock").exists(),
            "the persistent lock file is never unlinked"
        );
        drop(first);
        let again = InstanceOwnership::acquire(&root).expect("reacquire existing file");
        drop(again);
        std::fs::remove_dir_all(&root).expect("cleanup test root");
    }

    #[cfg(unix)]
    #[test]
    fn canonical_root_aliases_derive_one_lock_path() {
        let base = {
            let base = std::env::temp_dir()
                .join(format!("orxnud-instance-lock-alias-{}", std::process::id()));
            let mut created = None;
            for attempt in 0..64u32 {
                let candidate = if attempt == 0 {
                    base.clone()
                } else {
                    std::path::PathBuf::from(format!("{}-{attempt:x}", base.display()))
                };
                #[allow(unused_mut)]
                // mutated only by the cfg(unix) mode() below; unused on Windows
                let mut builder = std::fs::DirBuilder::new();
                #[cfg(unix)]
                {
                    use std::os::unix::fs::DirBuilderExt;
                    builder.mode(0o700);
                }
                match builder.create(&candidate) {
                    Ok(()) => {
                        #[cfg(unix)]
                        {
                            use std::os::unix::fs::PermissionsExt;
                            let mode = std::fs::metadata(&candidate)
                                .expect("workspace metadata")
                                .permissions()
                                .mode()
                                & 0o777;
                            assert_eq!(
                                mode, 0o700,
                                "temp workspace must be private: {candidate:?}"
                            );
                        }
                        created = Some(candidate);
                        break;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                    Err(e) => panic!("create private temp dir {candidate:?}: {e}"),
                }
            }
            created.expect("could not create a unique private temp dir")
        };
        let real = base.join("real");
        std::fs::create_dir_all(&real).expect("real root");
        let alias = base.join("alias");
        std::os::unix::fs::symlink(&real, &alias).expect("alias");
        let real_canonical = std::fs::canonicalize(&real).expect("canonical real");
        let alias_canonical = std::fs::canonicalize(&alias).expect("canonical alias");
        assert_eq!(real_canonical, alias_canonical);
        assert_eq!(
            lock_path_for_root(&real_canonical),
            lock_path_for_root(&alias_canonical)
        );
        std::fs::remove_dir_all(&base).expect("cleanup");
    }

    #[cfg(unix)]
    #[test]
    fn a_symlink_lock_target_is_refused() {
        let root = {
            let base = std::env::temp_dir().join(format!(
                "orxnud-instance-lock-{}-symlink",
                std::process::id()
            ));
            let mut created = None;
            for attempt in 0..64u32 {
                let candidate = if attempt == 0 {
                    base.clone()
                } else {
                    std::path::PathBuf::from(format!("{}-{attempt:x}", base.display()))
                };
                #[allow(unused_mut)]
                // mutated only by the cfg(unix) mode() below; unused on Windows
                let mut builder = std::fs::DirBuilder::new();
                #[cfg(unix)]
                {
                    use std::os::unix::fs::DirBuilderExt;
                    builder.mode(0o700);
                }
                match builder.create(&candidate) {
                    Ok(()) => {
                        #[cfg(unix)]
                        {
                            use std::os::unix::fs::PermissionsExt;
                            let mode = std::fs::metadata(&candidate)
                                .expect("workspace metadata")
                                .permissions()
                                .mode()
                                & 0o777;
                            assert_eq!(
                                mode, 0o700,
                                "temp workspace must be private: {candidate:?}"
                            );
                        }
                        created = Some(candidate);
                        break;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                    Err(e) => panic!("create private temp dir {candidate:?}: {e}"),
                }
            }
            created.expect("could not create a unique private temp dir")
        };
        let target = root.join("elsewhere.lock");
        std::fs::write(&target, b"").expect("target");
        let link = root.join("daemon.lock");
        std::os::unix::fs::symlink(&target, &link).expect("symlink");
        assert!(matches!(
            InstanceOwnership::acquire(&root),
            Err(InstanceOwnershipError::Unavailable { .. })
        ));
        std::fs::remove_dir_all(&root).expect("cleanup test root");
    }

    /// The child half of the cross-process test below. It is selected by an env var so
    /// it never runs as an ordinary test case.
    #[cfg(unix)]
    #[test]
    fn instance_ownership_child_holder() {
        let Ok(root) = std::env::var("ORXNUD_LOCK_TEST_ROOT") else {
            return;
        };
        let root = std::path::PathBuf::from(root);
        let release = root.join("release");
        let guard = InstanceOwnership::acquire(&root).expect("child acquired");
        std::fs::write(root.join("held"), b"held").expect("marker");
        while !release.exists() {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        drop(guard);
    }

    #[cfg(unix)]
    #[test]
    fn cross_process_ownership_is_exclusive_and_released_on_exit() {
        let root = {
            let base = std::env::temp_dir().join(format!(
                "orxnud-instance-lock-{}-cross-process",
                std::process::id()
            ));
            let mut created = None;
            for attempt in 0..64u32 {
                let candidate = if attempt == 0 {
                    base.clone()
                } else {
                    std::path::PathBuf::from(format!("{}-{attempt:x}", base.display()))
                };
                #[allow(unused_mut)]
                // mutated only by the cfg(unix) mode() below; unused on Windows
                let mut builder = std::fs::DirBuilder::new();
                #[cfg(unix)]
                {
                    use std::os::unix::fs::DirBuilderExt;
                    builder.mode(0o700);
                }
                match builder.create(&candidate) {
                    Ok(()) => {
                        #[cfg(unix)]
                        {
                            use std::os::unix::fs::PermissionsExt;
                            let mode = std::fs::metadata(&candidate)
                                .expect("workspace metadata")
                                .permissions()
                                .mode()
                                & 0o777;
                            assert_eq!(
                                mode, 0o700,
                                "temp workspace must be private: {candidate:?}"
                            );
                        }
                        created = Some(candidate);
                        break;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                    Err(e) => panic!("create private temp dir {candidate:?}: {e}"),
                }
            }
            created.expect("could not create a unique private temp dir")
        };
        let exe = std::env::current_exe().expect("current exe");
        let mut child = std::process::Command::new(exe)
            .arg("--exact")
            .arg("instance_ownership::tests::instance_ownership_child_holder")
            .env("ORXNUD_LOCK_TEST_ROOT", &root)
            .spawn()
            .expect("spawn child holder");

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !root.join("held").exists() && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(root.join("held").exists(), "child never acquired the lock");
        assert!(matches!(
            InstanceOwnership::acquire(&root),
            Err(InstanceOwnershipError::AlreadyOwned(_))
        ));

        std::fs::write(root.join("release"), b"go").expect("release child");
        assert!(
            child.wait().expect("wait").success(),
            "child exited cleanly"
        );
        let after = InstanceOwnership::acquire(&root).expect("acquire after child exit");
        drop(after);
        std::fs::remove_dir_all(&root).expect("cleanup test root");
    }
}
