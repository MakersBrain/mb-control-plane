use std::io;
use std::path::Path;
use std::time::Duration;

use control_driver_os::DescriptorRelativeHostLock;

const LOCK_DIRECTORY: &str = ".driver-locks";
const SHARED_ODOO_LOCK: &str = "shared-odoo.lock";
const LOCK_RETRY_INTERVAL: Duration = Duration::from_millis(50);

/// Cross-process authority for effects on the one shared Odoo runtime.
///
/// The guard is intentionally independent of PostgreSQL authority. Callers
/// acquire it before database admission and retain it until the exact driver
/// receipt has been finalized. Dropping the future while it is waiting drops
/// its file descriptor; dropping the returned guard releases the advisory
/// lock, including during unwinding.
pub struct SharedOdooHostGuard {
    lock: DescriptorRelativeHostLock,
}

impl SharedOdooHostGuard {
    /// Creates or validates the private host-lock directory.
    ///
    /// # Errors
    ///
    /// Returns an I/O error when the route root or lock directory violates the
    /// descriptor-relative ownership, mode, type, or link-count invariants.
    pub fn prepare(route_root: &Path) -> io::Result<()> {
        DescriptorRelativeHostLock::prepare(route_root, LOCK_DIRECTORY)
    }

    /// Waits asynchronously for exclusive shared-Odoo host authority.
    ///
    /// # Errors
    ///
    /// Returns an I/O error when the lock cannot be opened, acquired, or
    /// revalidated against its named filesystem identity.
    pub async fn acquire(route_root: &Path) -> io::Result<Self> {
        let lock = DescriptorRelativeHostLock::open(route_root, LOCK_DIRECTORY, SHARED_ODOO_LOCK)?;
        loop {
            match lock.try_lock() {
                Ok(()) => {
                    lock.validate_named_identity()?;
                    return Ok(Self { lock });
                }
                Err(std::fs::TryLockError::WouldBlock) => {
                    tokio::time::sleep(LOCK_RETRY_INTERVAL).await;
                }
                Err(std::fs::TryLockError::Error(error)) => return Err(error),
            }
        }
    }

    /// Duplicate both descriptors so an asynchronous cleanup task can retain
    /// the same advisory-lock open file description after its caller drops.
    /// # Errors
    ///
    /// Returns an I/O error when either retained descriptor cannot be cloned.
    pub fn try_clone(&self) -> io::Result<Self> {
        Ok(Self {
            lock: self.lock.try_clone()?,
        })
    }
}

#[cfg(test)]
fn lock_path(route_root: &Path) -> std::path::PathBuf {
    route_root.join(LOCK_DIRECTORY).join(SHARED_ODOO_LOCK)
}

#[cfg(test)]
mod tests {
    use std::fs::{DirBuilder, hard_link};
    use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _, symlink};
    use std::path::PathBuf;
    use std::process::Stdio;
    use std::time::Instant;

    use super::*;
    use uuid::Uuid;

    fn root() -> PathBuf {
        let path = std::env::temp_dir().join(format!("mb-shared-odoo-lock-{}", Uuid::new_v4()));
        DirBuilder::new().mode(0o750).create(&path).unwrap();
        path
    }

    #[tokio::test]
    async fn rejects_symlinks_wrong_modes_and_hard_links() {
        let directory_symlink_root = root();
        let substituted = directory_symlink_root.join("substituted-locks");
        DirBuilder::new().mode(0o700).create(&substituted).unwrap();
        symlink(&substituted, directory_symlink_root.join(LOCK_DIRECTORY)).unwrap();
        assert!(SharedOdooHostGuard::prepare(&directory_symlink_root).is_err());

        let symlink_root = root();
        SharedOdooHostGuard::prepare(&symlink_root).unwrap();
        let path = lock_path(&symlink_root);
        let victim = symlink_root.join("victim");
        std::fs::write(&victim, b"").unwrap();
        std::fs::set_permissions(&victim, std::fs::Permissions::from_mode(0o600)).unwrap();
        symlink(&victim, &path).unwrap();
        assert!(SharedOdooHostGuard::acquire(&symlink_root).await.is_err());

        let mode_root = root();
        let guard = SharedOdooHostGuard::acquire(&mode_root).await.unwrap();
        drop(guard);
        std::fs::set_permissions(
            lock_path(&mode_root),
            std::fs::Permissions::from_mode(0o640),
        )
        .unwrap();
        assert!(SharedOdooHostGuard::acquire(&mode_root).await.is_err());

        let link_root = root();
        let guard = SharedOdooHostGuard::acquire(&link_root).await.unwrap();
        drop(guard);
        hard_link(lock_path(&link_root), link_root.join("second-link")).unwrap();
        assert!(SharedOdooHostGuard::acquire(&link_root).await.is_err());

        for path in [directory_symlink_root, symlink_root, mode_root, link_root] {
            std::fs::remove_dir_all(path).unwrap();
        }
    }

    #[tokio::test]
    async fn cancelled_waiter_does_not_retain_the_lock() {
        let root = root();
        let first = SharedOdooHostGuard::acquire(&root).await.unwrap();
        let waiting_root = root.clone();
        let waiter = tokio::spawn(async move { SharedOdooHostGuard::acquire(&waiting_root).await });
        tokio::time::sleep(Duration::from_millis(100)).await;
        waiter.abort();
        assert!(waiter.await.is_err());
        drop(first);
        tokio::time::timeout(Duration::from_secs(1), SharedOdooHostGuard::acquire(&root))
            .await
            .expect("a cancelled waiter must release its descriptor")
            .unwrap();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn cloned_guard_retains_lock_after_original_is_dropped() {
        let root = root();
        let original = SharedOdooHostGuard::acquire(&root).await.unwrap();
        let retained = original.try_clone().unwrap();
        drop(original);

        assert!(
            tokio::time::timeout(
                Duration::from_millis(100),
                SharedOdooHostGuard::acquire(&root),
            )
            .await
            .is_err()
        );
        drop(retained);
        tokio::time::timeout(Duration::from_secs(1), SharedOdooHostGuard::acquire(&root))
            .await
            .unwrap()
            .unwrap();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn another_process_cannot_enter_until_the_holder_exits() {
        let root = root();
        let ready = root.join("child-ready");
        let mut child = tokio::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--ignored",
                "--exact",
                "host_guard::tests::process_lock_holder",
            ])
            .env("MB_HOST_GUARD_TEST_ROOT", &root)
            .env("MB_HOST_GUARD_TEST_READY", &ready)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while !ready.is_file() && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(
            ready.is_file(),
            "lock-holder subprocess did not become ready"
        );
        assert!(
            tokio::time::timeout(
                Duration::from_millis(150),
                SharedOdooHostGuard::acquire(&root)
            )
            .await
            .is_err(),
            "a second process entered the shared Odoo effect boundary"
        );
        child.kill().await.unwrap();
        child.wait().await.unwrap();
        tokio::time::timeout(Duration::from_secs(1), SharedOdooHostGuard::acquire(&root))
            .await
            .expect("process exit must release the advisory lock")
            .unwrap();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    #[ignore = "subprocess helper for the cross-process host-guard test"]
    async fn process_lock_holder() {
        let Some(root) = std::env::var_os("MB_HOST_GUARD_TEST_ROOT").map(PathBuf::from) else {
            return;
        };
        let ready = std::env::var_os("MB_HOST_GUARD_TEST_READY")
            .map(PathBuf::from)
            .expect("the subprocess ready path is required");
        let _guard = SharedOdooHostGuard::acquire(&root).await.unwrap();
        std::fs::write(ready, b"ready").unwrap();
        std::future::pending::<()>().await;
    }
}
