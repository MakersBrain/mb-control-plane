//! Audited operating-system capabilities used by the deployment driver.
//!
//! This crate owns the small amount of unsafe code required to turn operating-
//! system resources into safe Rust types. Callers receive only owned safe types;
//! raw descriptors and pointers never cross the crate boundary.
#![deny(missing_docs)]

#[cfg(test)]
static FILE_DESCRIPTOR_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

pub use host_lock::DescriptorRelativeHostLock;
pub use systemd_socket::{InheritedSocketError, adopt_systemd_unix_listener};

/// Process-global and Unix filesystem helpers used to construct fault-test fixtures.
///
/// These capabilities keep the required unsafe operations inside this audited OS
/// boundary. They are intentionally narrow and should not be used by production
/// driver paths.
#[expect(
    unsafe_code,
    reason = "test fixtures require serialized process environment and Unix libc operations"
)]
pub mod test_fixture {
    use std::cell::RefCell;
    use std::ffi::{CString, OsStr, OsString};
    use std::fs::File;
    use std::io;
    use std::os::fd::AsRawFd as _;
    use std::os::unix::ffi::OsStrExt as _;
    use std::path::Path;
    use std::sync::{Mutex, MutexGuard};

    static ENVIRONMENT_LOCK: Mutex<()> = Mutex::new(());

    /// An exclusive, restoring fixture for process-environment mutation.
    ///
    /// The fixture snapshots each variable before its first mutation and restores
    /// every snapshot when dropped. Tests that mutate or depend on these variables
    /// must keep this fixture alive for the entire operation so all such access is
    /// serialized by the same process-global lock.
    pub struct ProcessEnvironment {
        _guard: MutexGuard<'static, ()>,
        originals: RefCell<Vec<(OsString, Option<OsString>)>>,
    }

    impl ProcessEnvironment {
        /// Acquires exclusive access to environment-dependent test setup.
        #[must_use]
        pub fn lock() -> Self {
            Self {
                _guard: ENVIRONMENT_LOCK
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner()),
                originals: RefCell::new(Vec::new()),
            }
        }

        /// Sets a variable for the lifetime of this fixture.
        pub fn set(&self, name: impl AsRef<OsStr>, value: impl AsRef<OsStr>) {
            let name = name.as_ref();
            self.remember(name);
            // SAFETY: the process-global fixture lock remains held until Drop;
            // participating tests route all environment mutation through this API.
            unsafe { std::env::set_var(name, value) };
        }

        /// Removes a variable for the lifetime of this fixture.
        pub fn remove(&self, name: impl AsRef<OsStr>) {
            let name = name.as_ref();
            self.remember(name);
            // SAFETY: the process-global fixture lock remains held until Drop;
            // participating tests route all environment mutation through this API.
            unsafe { std::env::remove_var(name) };
        }

        fn remember(&self, name: &OsStr) {
            let mut originals = self.originals.borrow_mut();
            if originals
                .iter()
                .any(|(recorded, _)| recorded.as_os_str() == name)
            {
                return;
            }
            originals.push((name.to_owned(), std::env::var_os(name)));
        }
    }

    impl Drop for ProcessEnvironment {
        fn drop(&mut self) {
            for (name, original) in self.originals.get_mut().drain(..).rev() {
                // SAFETY: this fixture still holds the process-global lock and is
                // restoring the exact snapshot captured before its first mutation.
                unsafe {
                    if let Some(value) = original {
                        std::env::set_var(name, value);
                    } else {
                        std::env::remove_var(name);
                    }
                }
            }
        }
    }

    /// Returns the effective user ID of the current process.
    #[must_use]
    pub fn effective_user_id() -> u32 {
        // SAFETY: `geteuid` has no preconditions and dereferences no memory.
        unsafe { libc::geteuid() }
    }

    /// Changes an already-open fixture file to the conventional unprivileged owner.
    ///
    /// # Errors
    ///
    /// Returns an I/O error when the operating system rejects the ownership change.
    pub fn change_file_owner_to_nobody(file: &File) -> io::Result<()> {
        // SAFETY: the borrowed file owns a live descriptor for the duration of the
        // call, and `fchown` neither retains nor closes it.
        if unsafe { libc::fchown(file.as_raw_fd(), 65_534, 65_534) } == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    /// Creates a FIFO fixture at `path` with mode `0640` (subject to umask).
    ///
    /// # Errors
    ///
    /// Returns an invalid-input error for a path containing NUL, or the operating
    /// system error returned while creating the FIFO.
    pub fn create_fifo(path: &Path) -> io::Result<()> {
        let path = CString::new(path.as_os_str().as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "FIFO path contains a NUL"))?;
        // SAFETY: the C string is NUL-terminated and remains alive for the call;
        // `mkfifo` retains no pointer.
        if unsafe { libc::mkfifo(path.as_ptr(), 0o640) } == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _, symlink};
        use std::sync::atomic::{AtomicU64, Ordering};

        fn unique_path(label: &str) -> std::path::PathBuf {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            std::env::temp_dir().join(format!(
                "control-driver-os-{label}-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ))
        }

        #[test]
        fn environment_fixture_restores_original_values() {
            let name = format!("CONTROL_DRIVER_OS_FIXTURE_{}", std::process::id());
            let original = std::env::var_os(&name);
            {
                let environment = ProcessEnvironment::lock();
                environment.set(&name, "first");
                environment.set(&name, "second");
                assert_eq!(std::env::var_os(&name), Some(OsString::from("second")));
                environment.remove(&name);
                assert_eq!(std::env::var_os(&name), None);
            }
            assert_eq!(std::env::var_os(name), original);
        }

        #[test]
        fn fifo_fixture_has_bounded_mode_and_does_not_follow_symlinks() {
            let _test_lock = crate::os::FILE_DESCRIPTOR_TEST_LOCK.lock().unwrap();
            let root = unique_path("fifo");
            std::fs::create_dir(&root).unwrap();
            let fifo = root.join("fixture");
            let umask = current_umask();
            create_fifo(&fifo).unwrap();
            let metadata = std::fs::symlink_metadata(&fifo).unwrap();
            assert!(metadata.file_type().is_fifo());
            assert_eq!(metadata.mode() & 0o777, 0o640 & !umask);
            assert_eq!(metadata.uid(), effective_user_id());

            let victim = root.join("victim");
            std::fs::write(&victim, b"unchanged").unwrap();
            let link = root.join("link");
            symlink(&victim, &link).unwrap();
            assert_eq!(
                create_fifo(&link).unwrap_err().kind(),
                io::ErrorKind::AlreadyExists
            );
            assert_eq!(std::fs::read(victim).unwrap(), b"unchanged");
            std::fs::remove_dir_all(root).unwrap();
        }

        fn current_umask() -> u32 {
            // SAFETY: the test holds the crate's filesystem-test mutex, ensuring
            // the process-global umask is restored before any peer fixture runs.
            let previous = unsafe { libc::umask(0) };
            unsafe { libc::umask(previous) };
            previous
        }
    }
}

/// Safe descriptor-relative filesystem operations for driver-owned trees.
#[expect(
    unsafe_code,
    reason = "descriptor-relative filesystem capabilities require audited libc calls"
)]
pub mod descriptor {
    use std::ffi::{CStr, CString};
    use std::fs::File;
    use std::io;
    use std::os::fd::{AsRawFd as _, FromRawFd as _};
    use std::os::unix::ffi::OsStrExt as _;
    use std::os::unix::fs::MetadataExt as _;
    use std::path::Path;

    /// Opens a directory without following a final symlink.
    ///
    /// # Errors
    ///
    /// Returns an I/O error for an invalid path or failed descriptor operation.
    pub fn open_directory(path: &Path) -> io::Result<File> {
        let path = CString::new(path.as_os_str().as_bytes())
            .map_err(|_| invalid_input("directory path contains a NUL"))?;
        // SAFETY: the NUL-terminated path remains live for the call. A successful
        // descriptor is transferred exactly once into `File`.
        let descriptor = unsafe {
            libc::open(
                path.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        owned_file(descriptor)
    }

    /// Opens a direct child directory without following symlinks.
    ///
    /// # Errors
    ///
    /// Returns an I/O error when `name` is not one direct component or opening fails.
    pub fn open_at_directory(parent: &File, name: &CStr) -> io::Result<File> {
        validate_child_name(name)?;
        // SAFETY: the owned parent and NUL-terminated direct-child name remain
        // live for the call. The flags reject symlinks and non-directories.
        let descriptor = unsafe {
            libc::openat(
                parent.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        owned_file(descriptor)
    }

    /// Opens a direct child for bounded nonblocking reads without following symlinks.
    ///
    /// # Errors
    ///
    /// Returns an I/O error when `name` is not one direct component or opening fails.
    pub fn open_at_file(parent: &File, name: &CStr) -> io::Result<File> {
        validate_child_name(name)?;
        let descriptor = unsafe {
            // SAFETY: the owned parent and direct-child name remain live. The
            // flags prevent symlink traversal and blocking on hostile special files.
            libc::openat(
                parent.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        owned_file(descriptor)
    }

    /// Opens a direct child for nonblocking append without following symlinks.
    ///
    /// # Errors
    ///
    /// Returns an I/O error when `name` is not one direct component or opening fails.
    pub fn open_at_append_file(parent: &File, name: &CStr) -> io::Result<File> {
        validate_child_name(name)?;
        // SAFETY: the owned parent and direct-child name remain live. The flags
        // prevent symlink traversal and blocking on hostile special files.
        let descriptor = unsafe {
            libc::openat(
                parent.as_raw_fd(),
                name.as_ptr(),
                libc::O_WRONLY
                    | libc::O_APPEND
                    | libc::O_NONBLOCK
                    | libc::O_NOFOLLOW
                    | libc::O_CLOEXEC,
            )
        };
        owned_file(descriptor)
    }

    /// Exclusively creates a direct child file with `mode`.
    ///
    /// # Errors
    ///
    /// Returns an I/O error when `name` is not one direct component or creation fails.
    pub fn create_at_file(parent: &File, name: &CStr, mode: u32) -> io::Result<File> {
        validate_child_name(name)?;
        // SAFETY: the owned parent and direct-child name remain live. `O_EXCL`
        // ensures a new descriptor, which is transferred exactly once to `File`.
        let descriptor = unsafe {
            libc::openat(
                parent.as_raw_fd(),
                name.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                mode,
            )
        };
        owned_file(descriptor)
    }

    /// Creates a direct child directory with `mode`.
    ///
    /// # Errors
    ///
    /// Returns an I/O error when `name` is not one direct component or creation fails.
    pub fn mkdir_at(parent: &File, name: &CStr, mode: u32) -> io::Result<()> {
        validate_child_name(name)?;
        // SAFETY: the owned parent and direct-child name remain live, and
        // `mkdirat` retains no pointers.
        if unsafe { libc::mkdirat(parent.as_raw_fd(), name.as_ptr(), mode) } == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    /// Creates a direct child symlink with the supplied target bytes.
    ///
    /// The target may contain separators; only the new link name is constrained
    /// to a direct child of `parent`.
    ///
    /// # Errors
    ///
    /// Returns an I/O error when `name` is invalid or creation fails.
    pub fn symlink_at(target: &CStr, parent: &File, name: &CStr) -> io::Result<()> {
        validate_child_name(name)?;
        // SAFETY: the owned parent and both NUL-terminated strings remain live,
        // and `symlinkat` retains no pointers.
        if unsafe { libc::symlinkat(target.as_ptr(), parent.as_raw_fd(), name.as_ptr()) } == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    /// Atomically exchanges two direct children of one directory.
    ///
    /// # Errors
    ///
    /// Returns an I/O error when either name is invalid or the exchange fails.
    pub fn rename_exchange(parent: &File, left: &CStr, right: &CStr) -> io::Result<()> {
        validate_child_name(left)?;
        validate_child_name(right)?;
        // SAFETY: the owned parent and direct-child names remain live. Both
        // operands use the same directory descriptor and pointers are not retained.
        let result = unsafe {
            libc::renameat2(
                parent.as_raw_fd(),
                left.as_ptr(),
                parent.as_raw_fd(),
                right.as_ptr(),
                libc::RENAME_EXCHANGE,
            )
        };
        if result == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    /// Removes a direct child file, symlink, or directory.
    ///
    /// # Errors
    ///
    /// Returns an I/O error when `name` is invalid or removal fails.
    pub fn unlink_at(parent: &File, name: &CStr, directory: bool) -> io::Result<()> {
        validate_child_name(name)?;
        let flags = if directory { libc::AT_REMOVEDIR } else { 0 };
        // SAFETY: the owned parent and direct-child name remain live and no
        // pointer is retained by `unlinkat`.
        if unsafe { libc::unlinkat(parent.as_raw_fd(), name.as_ptr(), flags) } == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    /// Reads an owned direct-child symlink into a bounded byte vector.
    ///
    /// The symlink must be owned by the effective user and have one link.
    ///
    /// # Errors
    ///
    /// Returns an I/O error for invalid names, unsafe metadata, oversized
    /// targets, or failed descriptor operations.
    pub fn read_link_at(parent: &File, name: &CStr, bound: usize) -> io::Result<Vec<u8>> {
        validate_child_name(name)?;
        validate_symlink_at(parent, name)?;
        let capacity = bound
            .checked_add(1)
            .ok_or_else(|| invalid_input("symlink target bound overflows"))?;
        let mut buffer = vec![0_u8; capacity];
        // SAFETY: the owned parent, NUL-terminated name, and writable buffer
        // remain live for the call; `readlinkat` writes at most `buffer.len()`.
        let length = unsafe {
            libc::readlinkat(
                parent.as_raw_fd(),
                name.as_ptr(),
                buffer.as_mut_ptr().cast(),
                buffer.len(),
            )
        };
        if length < 0 {
            return Err(io::Error::last_os_error());
        }
        let length = usize::try_from(length).map_err(io::Error::other)?;
        if length > bound {
            return Err(io::Error::other("symlink target exceeds its bound"));
        }
        buffer.truncate(length);
        Ok(buffer)
    }

    /// Visits every UTF-8 direct-child name from an independently opened stream.
    ///
    /// Opening a fresh `.` descriptor avoids sharing directory-enumeration offsets
    /// with other readers of `directory`.
    ///
    /// # Errors
    ///
    /// Returns an I/O error when enumeration, UTF-8 validation, the visitor, or
    /// stream closure fails.
    pub fn visit_utf8_entries(
        directory: &File,
        invalid_utf8_message: &'static str,
        mut visitor: impl FnMut(&str) -> io::Result<()>,
    ) -> io::Result<()> {
        // SAFETY: the owned directory remains live; `.` is a static direct-child
        // name. A successful call returns a newly owned descriptor.
        let duplicate = unsafe {
            libc::openat(
                directory.as_raw_fd(),
                c".".as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if duplicate < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `duplicate` is newly owned. On success `fdopendir` consumes it,
        // and `closedir` below closes the stream on every subsequent path.
        let stream = unsafe { libc::fdopendir(duplicate) };
        if stream.is_null() {
            // SAFETY: `fdopendir` did not consume the descriptor on failure.
            unsafe { libc::close(duplicate) };
            return Err(io::Error::last_os_error());
        }
        let result = (|| {
            loop {
                // SAFETY: this thread exclusively owns `stream`; clearing errno
                // distinguishes end-of-stream from a failed `readdir` call.
                unsafe { *libc::__errno_location() = 0 };
                // SAFETY: `stream` is open and used only by this thread.
                let entry = unsafe { libc::readdir(stream) };
                if entry.is_null() {
                    // SAFETY: reading thread-local errno has no preconditions.
                    let errno = unsafe { *libc::__errno_location() };
                    if errno != 0 {
                        return Err(io::Error::from_raw_os_error(errno));
                    }
                    break;
                }
                // SAFETY: POSIX guarantees `d_name` is NUL terminated for a
                // successful `readdir` result valid until the next call.
                let bytes = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) }.to_bytes();
                if matches!(bytes, b"." | b"..") {
                    continue;
                }
                let name = std::str::from_utf8(bytes)
                    .map_err(|_| io::Error::other(invalid_utf8_message))?;
                visitor(name)?;
            }
            Ok(())
        })();
        // SAFETY: `stream` was successfully created and has not been closed.
        let close_result = unsafe { libc::closedir(stream) };
        if close_result != 0 {
            return Err(io::Error::last_os_error());
        }
        result
    }

    /// Validates a directory's type, effective-user ownership, and exact mode.
    ///
    /// # Errors
    ///
    /// Returns an I/O error when metadata cannot be read or an invariant fails.
    pub fn validate_directory(
        file: &File,
        expected_mode: u32,
        description: &str,
    ) -> io::Result<()> {
        let metadata = file.metadata()?;
        if !metadata.file_type().is_dir()
            || metadata.uid() != effective_uid()
            || metadata.mode() & 0o7777 != expected_mode
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("{description} has unsafe type, ownership, or mode"),
            ));
        }
        Ok(())
    }

    /// Validates a regular file's type, owner, exact mode, and link count.
    ///
    /// # Errors
    ///
    /// Returns an I/O error when metadata cannot be read or an invariant fails.
    pub fn validate_regular_file(
        file: &File,
        expected_mode: u32,
        description: &str,
    ) -> io::Result<()> {
        let metadata = file.metadata()?;
        if !metadata.file_type().is_file()
            || metadata.uid() != effective_uid()
            || metadata.mode() & 0o7777 != expected_mode
            || metadata.nlink() != 1
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("{description} has unsafe type, ownership, mode, or link count"),
            ));
        }
        Ok(())
    }

    /// Validates a direct-child symlink's type, owner, and link count.
    ///
    /// # Errors
    ///
    /// Returns an I/O error when `name` is invalid, metadata inspection fails,
    /// or the child is not a singly linked symlink owned by the effective user.
    pub fn validate_symlink_at(parent: &File, name: &CStr) -> io::Result<()> {
        let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
        // SAFETY: `stat` provides writable correctly sized storage, while the
        // owned parent and NUL-terminated name remain live for the call.
        let result = unsafe {
            libc::fstatat(
                parent.as_raw_fd(),
                name.as_ptr(),
                stat.as_mut_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if result != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: successful `fstatat` initialized the complete structure.
        let stat = unsafe { stat.assume_init() };
        if stat.st_mode & libc::S_IFMT != libc::S_IFLNK
            || stat.st_uid != effective_uid()
            || stat.st_nlink != 1
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "symlink has unsafe type, ownership, or link count",
            ));
        }
        Ok(())
    }

    fn effective_uid() -> u32 {
        // SAFETY: `geteuid` has no preconditions and dereferences no memory.
        unsafe { libc::geteuid() }
    }

    fn owned_file(descriptor: libc::c_int) -> io::Result<File> {
        if descriptor < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: a successful `open` or `openat` returned a new uniquely owned
        // descriptor, which is transferred exactly once into `File`.
        Ok(unsafe { File::from_raw_fd(descriptor) })
    }

    fn validate_child_name(name: &CStr) -> io::Result<()> {
        let bytes = name.to_bytes();
        if bytes.is_empty() || matches!(bytes, b"." | b"..") || bytes.contains(&b'/') {
            Err(invalid_input(
                "descriptor-relative name must be one non-special path component",
            ))
        } else {
            Ok(())
        }
    }

    fn invalid_input(message: &'static str) -> io::Error {
        io::Error::new(io::ErrorKind::InvalidInput, message)
    }

    #[cfg(test)]
    mod tests {
        use std::ffi::CString;
        use std::fs::DirBuilder;
        use std::os::unix::fs::{DirBuilderExt as _, symlink};
        use std::sync::atomic::{AtomicU64, Ordering};

        use super::{open_at_directory, open_at_file, open_directory};

        static NEXT_DIRECTORY: AtomicU64 = AtomicU64::new(0);

        fn root() -> std::path::PathBuf {
            let sequence = NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed);
            let root = std::env::temp_dir().join(format!(
                "control-driver-descriptor-{}-{sequence}",
                std::process::id()
            ));
            DirBuilder::new().mode(0o750).create(&root).unwrap();
            root
        }

        #[test]
        fn direct_child_operations_reject_escape_names() {
            let _test_lock = crate::os::FILE_DESCRIPTOR_TEST_LOCK.lock().unwrap();
            let root_path = root();
            let root = open_directory(&root_path).unwrap();
            for name in ["", ".", "..", "../outside", "/tmp/outside"] {
                let name = CString::new(name).unwrap();
                assert!(open_at_file(&root, &name).is_err());
                assert!(open_at_directory(&root, &name).is_err());
            }
            std::fs::remove_dir_all(root_path).unwrap();
        }

        #[test]
        fn opens_neither_root_nor_child_directory_symlinks() {
            let _test_lock = crate::os::FILE_DESCRIPTOR_TEST_LOCK.lock().unwrap();
            let root_path = root();
            let target = root_path.join("target");
            DirBuilder::new().mode(0o750).create(&target).unwrap();
            let child = root_path.join("child");
            symlink(&target, &child).unwrap();
            assert!(open_directory(&child).is_err());
            let root = open_directory(&root_path).unwrap();
            assert!(open_at_directory(&root, &CString::new("child").unwrap()).is_err());
            std::fs::remove_dir_all(root_path).unwrap();
        }
    }
}

mod systemd_socket {
    use std::error::Error;
    use std::fmt;
    use std::io;
    use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd, RawFd};
    use std::os::unix::net::UnixListener;
    use std::path::Path;
    use std::sync::atomic::{AtomicBool, Ordering};

    const SYSTEMD_FIRST_FD: RawFd = 3;
    static SYSTEMD_FD_ADOPTED: AtomicBool = AtomicBool::new(false);

    /// A bounded failure while validating or adopting a systemd socket.
    #[derive(Debug)]
    pub enum InheritedSocketError {
        /// The process was not started with exactly one socket for its current PID.
        ActivationMismatch,
        /// The inherited descriptor is absent or cannot be inspected.
        DescriptorUnavailable(io::Error),
        /// The inherited descriptor has already been adopted by this process.
        AlreadyAdopted,
        /// The inherited descriptor is not an `AF_UNIX` stream socket.
        WrongSocketKind,
        /// The inherited socket is not listening for connections.
        NotListening,
        /// The inherited socket address could not be inspected.
        Address(io::Error),
        /// The inherited socket path differs from the configured path.
        PathMismatch,
        /// The inherited listener could not be switched to nonblocking mode.
        Nonblocking(io::Error),
    }

    impl fmt::Display for InheritedSocketError {
        fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            let message = match self {
                Self::ActivationMismatch => {
                    "the process requires exactly one systemd-activated socket"
                }
                Self::DescriptorUnavailable(_) => "the inherited descriptor is unavailable",
                Self::AlreadyAdopted => "the inherited descriptor was already adopted",
                Self::WrongSocketKind => "the inherited descriptor has the wrong socket kind",
                Self::NotListening => "the inherited socket is not listening",
                Self::Address(_) => "the inherited socket address is unavailable",
                Self::PathMismatch => "the inherited socket path differs from the configured path",
                Self::Nonblocking(_) => "the inherited socket could not enter nonblocking mode",
            };
            formatter.write_str(message)
        }
    }

    impl Error for InheritedSocketError {
        fn source(&self) -> Option<&(dyn Error + 'static)> {
            match self {
                Self::DescriptorUnavailable(error)
                | Self::Address(error)
                | Self::Nonblocking(error) => Some(error),
                Self::ActivationMismatch
                | Self::AlreadyAdopted
                | Self::WrongSocketKind
                | Self::NotListening
                | Self::PathMismatch => None,
            }
        }
    }

    /// Adopts systemd's first inherited descriptor as an owned Unix listener.
    ///
    /// The operation succeeds only when `LISTEN_PID` names the current process,
    /// `LISTEN_FDS` is exactly one, fd 3 is an open listening Unix stream socket,
    /// and its bound path equals `expected_path`. The returned listener is
    /// nonblocking. A descriptor is adopted at most once in the process.
    ///
    /// If validation fails before ownership transfer, this function leaves fd 3
    /// untouched. Once ownership transfers, every error closes the descriptor.
    ///
    /// # Errors
    ///
    /// Returns [`InheritedSocketError`] when activation metadata is invalid, the
    /// descriptor is unavailable or has the wrong socket type/state/path, the
    /// descriptor was already adopted, or nonblocking configuration fails.
    pub fn adopt_systemd_unix_listener(
        expected_path: &Path,
    ) -> Result<UnixListener, InheritedSocketError> {
        if !activation_matches_current_process(
            std::env::var("LISTEN_PID").ok().as_deref(),
            std::env::var("LISTEN_FDS").ok().as_deref(),
        ) {
            return Err(InheritedSocketError::ActivationMismatch);
        }
        adopt_unix_listener(SYSTEMD_FIRST_FD, expected_path, &SYSTEMD_FD_ADOPTED)
    }

    fn activation_matches_current_process(
        listen_pid: Option<&str>,
        listen_fds: Option<&str>,
    ) -> bool {
        listen_pid == Some(std::process::id().to_string().as_str()) && listen_fds == Some("1")
    }

    #[expect(
        unsafe_code,
        reason = "the systemd ABI transfers ownership of a validated inherited descriptor"
    )]
    fn adopt_unix_listener(
        raw_fd: RawFd,
        expected_path: &Path,
        adopted: &AtomicBool,
    ) -> Result<UnixListener, InheritedSocketError> {
        ensure_descriptor_open(raw_fd).map_err(InheritedSocketError::DescriptorUnavailable)?;
        if adopted
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Err(InheritedSocketError::AlreadyAdopted);
        }

        // SAFETY: `ensure_descriptor_open` proved the descriptor is currently open.
        // The systemd activation contract transfers its ownership to this process,
        // and the atomic claim above ensures this function constructs exactly one
        // owner. From this point, `OwnedFd` closes it on every error path.
        let descriptor = unsafe { OwnedFd::from_raw_fd(raw_fd) };
        validate_socket_kind(&descriptor)?;
        if socket_option(&descriptor, libc::SO_ACCEPTCONN)? != 1 {
            return Err(InheritedSocketError::NotListening);
        }

        let listener = UnixListener::from(descriptor);
        let address = listener
            .local_addr()
            .map_err(InheritedSocketError::Address)?;
        if address.as_pathname() != Some(expected_path) {
            return Err(InheritedSocketError::PathMismatch);
        }
        listener
            .set_nonblocking(true)
            .map_err(InheritedSocketError::Nonblocking)?;
        Ok(listener)
    }

    #[expect(
        unsafe_code,
        reason = "fcntl is required to validate an inherited descriptor before adoption"
    )]
    fn ensure_descriptor_open(raw_fd: RawFd) -> io::Result<()> {
        // SAFETY: `F_GETFD` takes no variadic argument and only inspects the integer
        // descriptor. An invalid descriptor is reported as `EBADF`.
        if unsafe { libc::fcntl(raw_fd, libc::F_GETFD) } == -1 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    fn validate_socket_kind(descriptor: &OwnedFd) -> Result<(), InheritedSocketError> {
        let domain = socket_option(descriptor, libc::SO_DOMAIN)?;
        let socket_type = socket_option(descriptor, libc::SO_TYPE)?;
        if domain == libc::AF_UNIX && socket_type == libc::SOCK_STREAM {
            Ok(())
        } else {
            Err(InheritedSocketError::WrongSocketKind)
        }
    }

    #[expect(
        unsafe_code,
        reason = "getsockopt is required to validate an inherited Unix listener"
    )]
    fn socket_option(
        descriptor: &OwnedFd,
        option: libc::c_int,
    ) -> Result<libc::c_int, InheritedSocketError> {
        let mut value: libc::c_int = 0;
        let mut length = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: `descriptor` is owned and open, while `value` and `length` point
        // to initialized writable storage of the sizes supplied to `getsockopt`.
        let result = unsafe {
            libc::getsockopt(
                descriptor.as_raw_fd(),
                libc::SOL_SOCKET,
                option,
                (&raw mut value).cast(),
                &raw mut length,
            )
        };
        if result == -1 {
            Err(InheritedSocketError::DescriptorUnavailable(
                io::Error::last_os_error(),
            ))
        } else {
            Ok(value)
        }
    }

    #[cfg(test)]
    mod tests {
        // A closed descriptor is proved from the other end of its socket: a test
        // on another thread may reuse the number as soon as it is free.
        use std::io::Read as _;
        use std::os::fd::IntoRawFd as _;
        use std::os::unix::net::{UnixDatagram, UnixListener, UnixStream};
        use std::path::PathBuf;
        use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

        use super::{
            InheritedSocketError, activation_matches_current_process, adopt_unix_listener,
        };

        static NEXT_DIRECTORY: AtomicU64 = AtomicU64::new(0);

        struct SocketFixture {
            directory: PathBuf,
            socket: PathBuf,
        }

        impl SocketFixture {
            fn new() -> Self {
                let sequence = NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed);
                let directory = std::env::temp_dir().join(format!(
                    "control-driver-os-{}-{sequence}",
                    std::process::id()
                ));
                std::fs::create_dir(&directory).unwrap();
                let socket = directory.join("driver.sock");
                Self { directory, socket }
            }
        }

        impl Drop for SocketFixture {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.directory);
            }
        }

        #[test]
        fn activation_requires_current_pid_and_exactly_one_descriptor() {
            let _test_lock = crate::os::FILE_DESCRIPTOR_TEST_LOCK.lock().unwrap();
            let pid = std::process::id().to_string();
            assert!(activation_matches_current_process(Some(&pid), Some("1")));
            assert!(!activation_matches_current_process(Some(&pid), Some("2")));
            assert!(!activation_matches_current_process(Some("0"), Some("1")));
            assert!(!activation_matches_current_process(None, Some("1")));
        }

        #[test]
        fn adoption_returns_an_owned_nonblocking_listener_at_the_expected_path() {
            let _test_lock = crate::os::FILE_DESCRIPTOR_TEST_LOCK.lock().unwrap();
            let fixture = SocketFixture::new();
            let raw_fd = UnixListener::bind(&fixture.socket).unwrap().into_raw_fd();
            let adopted = AtomicBool::new(false);

            let listener = adopt_unix_listener(raw_fd, &fixture.socket, &adopted).unwrap();

            assert_eq!(
                listener.local_addr().unwrap().as_pathname(),
                Some(fixture.socket.as_path())
            );
            assert_eq!(
                listener.accept().unwrap_err().kind(),
                std::io::ErrorKind::WouldBlock
            );
            assert!(adopted.load(Ordering::Acquire));
        }

        #[test]
        fn path_mismatch_closes_the_transferred_descriptor() {
            let _test_lock = crate::os::FILE_DESCRIPTOR_TEST_LOCK.lock().unwrap();
            let fixture = SocketFixture::new();
            let listener = UnixListener::bind(&fixture.socket).unwrap();
            let raw_fd = listener.into_raw_fd();
            let adopted = AtomicBool::new(false);

            let error =
                adopt_unix_listener(raw_fd, &fixture.directory.join("other.sock"), &adopted)
                    .unwrap_err();

            assert!(matches!(error, InheritedSocketError::PathMismatch));
            assert_eq!(
                UnixStream::connect(&fixture.socket).unwrap_err().kind(),
                std::io::ErrorKind::ConnectionRefused
            );
        }

        #[test]
        fn non_listener_socket_is_rejected_and_closed() {
            let _test_lock = crate::os::FILE_DESCRIPTOR_TEST_LOCK.lock().unwrap();
            let fixture = SocketFixture::new();
            let socket = UnixDatagram::bind(&fixture.socket).unwrap();
            let raw_fd = socket.into_raw_fd();
            let adopted = AtomicBool::new(false);

            let error = adopt_unix_listener(raw_fd, &fixture.socket, &adopted).unwrap_err();

            assert!(matches!(error, InheritedSocketError::WrongSocketKind));
            let sender = UnixDatagram::unbound().unwrap();
            assert_eq!(
                sender.send_to(b"x", &fixture.socket).unwrap_err().kind(),
                std::io::ErrorKind::ConnectionRefused
            );
        }

        #[test]
        fn non_listening_stream_is_rejected_and_closed() {
            let _test_lock = crate::os::FILE_DESCRIPTOR_TEST_LOCK.lock().unwrap();
            let (socket, peer) = UnixStream::pair().unwrap();
            let raw_fd = socket.into_raw_fd();
            let adopted = AtomicBool::new(false);

            let error = adopt_unix_listener(raw_fd, PathBuf::from("unused").as_path(), &adopted)
                .unwrap_err();

            assert!(matches!(error, InheritedSocketError::NotListening));
            peer.set_nonblocking(true).unwrap();
            assert_eq!((&peer).read(&mut [0]).unwrap(), 0, "the peer sees the end");
        }
    }
}

#[expect(
    unsafe_code,
    reason = "descriptor-relative host locks require audited libc filesystem calls"
)]
mod host_lock {
    use std::ffi::{CStr, CString};
    use std::fs::{File, TryLockError};
    use std::io;
    use std::os::fd::{AsRawFd as _, FromRawFd as _};
    use std::os::unix::ffi::OsStrExt as _;
    use std::os::unix::fs::MetadataExt as _;
    use std::path::Path;

    const ROOT_MODE: u32 = 0o750;
    const DIRECTORY_MODE: u32 = 0o700;
    const FILE_MODE: u32 = 0o600;

    /// An owned advisory-lock file opened beneath a validated directory descriptor.
    ///
    /// Construction rejects symlinks, unexpected ownership or modes, non-regular
    /// files, and hard links. The lock and its directory remain open for the
    /// lifetime of this value, and clones share the same advisory-lock open file
    /// description.
    #[derive(Debug)]
    pub struct DescriptorRelativeHostLock {
        file: File,
        directory: File,
        file_name: CString,
    }

    impl DescriptorRelativeHostLock {
        /// Creates or validates the private lock directory beneath `route_root`.
        ///
        /// `route_root` must be an owned mode-0750 directory. The child is opened
        /// without following symlinks and must be an owned mode-0700 directory.
        ///
        /// # Errors
        ///
        /// Returns an I/O error for invalid names, missing or unsafe paths,
        /// unexpected ownership/modes/types, or descriptor operations.
        pub fn prepare(route_root: &Path, directory_name: &str) -> io::Result<()> {
            open_lock_directory(route_root, directory_name).map(drop)
        }

        /// Opens a descriptor-relative advisory lock beneath `route_root`.
        ///
        /// The lock file is created mode 0600 without following symlinks and must
        /// be an owned regular file with exactly one link.
        ///
        /// # Errors
        ///
        /// Returns an I/O error when the directory or lock-file security
        /// invariants fail, or an operating-system descriptor operation fails.
        pub fn open(route_root: &Path, directory_name: &str, file_name: &str) -> io::Result<Self> {
            let directory = open_lock_directory(route_root, directory_name)?;
            let file_name = c_name(file_name, "lock file name contains a NUL")?;
            let file = open_lock_file(&directory, &file_name, true)?;
            Ok(Self {
                file,
                directory,
                file_name,
            })
        }

        /// Attempts to acquire the process-wide advisory lock without blocking.
        ///
        /// # Errors
        ///
        /// Returns [`TryLockError`] when another holder owns the lock or the
        /// operating system rejects the lock operation.
        pub fn try_lock(&self) -> Result<(), TryLockError> {
            self.file.try_lock()
        }

        /// Reopens the named file and verifies that it is still the locked inode.
        ///
        /// # Errors
        ///
        /// Returns an I/O error if the name was substituted or any ownership,
        /// type, mode, or link-count invariant changed.
        pub fn validate_named_identity(&self) -> io::Result<()> {
            let opened = self.file.metadata()?;
            validate_lock_metadata(&opened)?;
            let named_file = open_lock_file(&self.directory, &self.file_name, false)?;
            let named = named_file.metadata()?;
            validate_lock_metadata(&named)?;
            if opened.dev() != named.dev() || opened.ino() != named.ino() {
                return Err(permission_denied(
                    "host lock file identity changed while acquiring authority",
                ));
            }
            Ok(())
        }

        /// Duplicates both descriptors while retaining the same lock description.
        ///
        /// # Errors
        ///
        /// Returns an I/O error if either descriptor cannot be duplicated.
        pub fn try_clone(&self) -> io::Result<Self> {
            Ok(Self {
                file: self.file.try_clone()?,
                directory: self.directory.try_clone()?,
                file_name: self.file_name.clone(),
            })
        }
    }

    fn open_lock_directory(route_root: &Path, directory_name: &str) -> io::Result<File> {
        let root = open_directory(route_root)?;
        validate_owned_directory(&root, ROOT_MODE)?;
        let name = c_name(directory_name, "lock directory name contains a NUL")?;
        // SAFETY: the validated parent descriptor and NUL-terminated name remain
        // live for the call; `mkdirat` writes no Rust-owned memory.
        let created = unsafe { libc::mkdirat(root.as_raw_fd(), name.as_ptr(), DIRECTORY_MODE) };
        if created != 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::EEXIST) {
                return Err(error);
            }
        }
        let directory = open_at_directory(&root, &name)?;
        validate_owned_directory(&directory, DIRECTORY_MODE)?;
        Ok(directory)
    }

    fn open_directory(path: &Path) -> io::Result<File> {
        let path = CString::new(path.as_os_str().as_bytes())
            .map_err(|_| invalid_input("lock root contains a NUL"))?;
        // SAFETY: the NUL-terminated path remains live for the call. On success,
        // `owned_file` transfers the new descriptor into exactly one `File`.
        let descriptor = unsafe {
            libc::open(
                path.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        owned_file(descriptor)
    }

    fn open_at_directory(parent: &File, name: &CStr) -> io::Result<File> {
        // SAFETY: the owned parent descriptor and NUL-terminated name remain live
        // for the call. The flags reject substituted symlinks and non-directories.
        let descriptor = unsafe {
            libc::openat(
                parent.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        owned_file(descriptor)
    }

    fn open_lock_file(directory: &File, name: &CStr, create: bool) -> io::Result<File> {
        let flags = libc::O_RDWR
            | libc::O_NOFOLLOW
            | libc::O_CLOEXEC
            | if create { libc::O_CREAT } else { 0 };
        // SAFETY: the owned directory descriptor and NUL-terminated name remain
        // live for the call. On success, ownership transfers once to `File`.
        let descriptor =
            unsafe { libc::openat(directory.as_raw_fd(), name.as_ptr(), flags, FILE_MODE) };
        let file = owned_file(descriptor)?;
        validate_lock_metadata(&file.metadata()?)?;
        Ok(file)
    }

    fn owned_file(descriptor: libc::c_int) -> io::Result<File> {
        if descriptor < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: a successful `open` or `openat` returned a new descriptor that
        // is uniquely owned here and transferred exactly once into `File`.
        Ok(unsafe { File::from_raw_fd(descriptor) })
    }

    fn validate_owned_directory(file: &File, expected_mode: u32) -> io::Result<()> {
        let metadata = file.metadata()?;
        if !metadata.file_type().is_dir()
            || metadata.uid() != effective_uid()
            || metadata.mode() & 0o7777 != expected_mode
        {
            return Err(permission_denied(
                "host lock directory has unsafe ownership, type, or mode",
            ));
        }
        Ok(())
    }

    fn validate_lock_metadata(metadata: &std::fs::Metadata) -> io::Result<()> {
        if !metadata.file_type().is_file()
            || metadata.uid() != effective_uid()
            || metadata.mode() & 0o7777 != FILE_MODE
            || metadata.nlink() != 1
        {
            return Err(permission_denied(
                "host lock file has unsafe ownership, type, mode, or link count",
            ));
        }
        Ok(())
    }

    fn effective_uid() -> u32 {
        // SAFETY: `geteuid` has no preconditions and dereferences no memory.
        unsafe { libc::geteuid() }
    }

    fn c_name(value: &str, message: &'static str) -> io::Result<CString> {
        if value.is_empty() || value == "." || value == ".." || value.as_bytes().contains(&b'/') {
            return Err(invalid_input(
                "host lock name must be one non-special path component",
            ));
        }
        CString::new(value).map_err(|_| invalid_input(message))
    }

    fn invalid_input(message: &'static str) -> io::Error {
        io::Error::new(io::ErrorKind::InvalidInput, message)
    }

    fn permission_denied(message: &'static str) -> io::Error {
        io::Error::new(io::ErrorKind::PermissionDenied, message)
    }

    #[cfg(test)]
    mod tests {
        use std::fs::{DirBuilder, hard_link};
        use std::os::unix::fs::{
            DirBuilderExt as _, MetadataExt as _, PermissionsExt as _, symlink,
        };
        use std::path::PathBuf;
        use std::sync::atomic::{AtomicU64, Ordering};

        use super::{DIRECTORY_MODE, DescriptorRelativeHostLock, FILE_MODE, effective_uid};

        static NEXT_DIRECTORY: AtomicU64 = AtomicU64::new(0);

        struct LockFixture(PathBuf);

        impl LockFixture {
            fn new() -> Self {
                let sequence = NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed);
                let root = std::env::temp_dir().join(format!(
                    "control-driver-host-lock-{}-{sequence}",
                    std::process::id()
                ));
                DirBuilder::new().mode(0o750).create(&root).unwrap();
                Self(root)
            }
        }

        impl Drop for LockFixture {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }

        #[test]
        fn creates_owned_directory_and_file_with_exact_modes() {
            let _test_lock = crate::os::FILE_DESCRIPTOR_TEST_LOCK.lock().unwrap();
            let fixture = LockFixture::new();
            let lock = DescriptorRelativeHostLock::open(&fixture.0, ".locks", "host.lock").unwrap();

            let directory = lock.directory.metadata().unwrap();
            let file = lock.file.metadata().unwrap();
            assert_eq!(directory.uid(), effective_uid());
            assert_eq!(directory.mode() & 0o7777, DIRECTORY_MODE);
            assert_eq!(file.uid(), effective_uid());
            assert_eq!(file.mode() & 0o7777, FILE_MODE);
            assert_eq!(file.nlink(), 1);
        }

        #[test]
        fn rejects_directory_and_file_symlinks() {
            let _test_lock = crate::os::FILE_DESCRIPTOR_TEST_LOCK.lock().unwrap();
            let directory_fixture = LockFixture::new();
            let target = directory_fixture.0.join("target");
            DirBuilder::new().mode(0o700).create(&target).unwrap();
            symlink(&target, directory_fixture.0.join(".locks")).unwrap();
            assert!(DescriptorRelativeHostLock::prepare(&directory_fixture.0, ".locks").is_err());

            let file_fixture = LockFixture::new();
            DescriptorRelativeHostLock::prepare(&file_fixture.0, ".locks").unwrap();
            let victim = file_fixture.0.join("victim");
            std::fs::write(&victim, b"").unwrap();
            std::fs::set_permissions(&victim, std::fs::Permissions::from_mode(FILE_MODE)).unwrap();
            symlink(&victim, file_fixture.0.join(".locks/host.lock")).unwrap();
            assert!(
                DescriptorRelativeHostLock::open(&file_fixture.0, ".locks", "host.lock").is_err()
            );
        }

        #[test]
        fn rejects_wrong_modes_and_hard_links() {
            let _test_lock = crate::os::FILE_DESCRIPTOR_TEST_LOCK.lock().unwrap();
            let mode_fixture = LockFixture::new();
            let lock =
                DescriptorRelativeHostLock::open(&mode_fixture.0, ".locks", "host.lock").unwrap();
            drop(lock);
            let lock_path = mode_fixture.0.join(".locks/host.lock");
            std::fs::set_permissions(&lock_path, std::fs::Permissions::from_mode(0o640)).unwrap();
            assert!(
                DescriptorRelativeHostLock::open(&mode_fixture.0, ".locks", "host.lock").is_err()
            );

            let link_fixture = LockFixture::new();
            let lock =
                DescriptorRelativeHostLock::open(&link_fixture.0, ".locks", "host.lock").unwrap();
            drop(lock);
            let lock_path = link_fixture.0.join(".locks/host.lock");
            hard_link(&lock_path, link_fixture.0.join("second-link")).unwrap();
            assert!(
                DescriptorRelativeHostLock::open(&link_fixture.0, ".locks", "host.lock").is_err()
            );
        }

        #[test]
        fn rejects_names_that_could_escape_the_validated_directory() {
            let _test_lock = crate::os::FILE_DESCRIPTOR_TEST_LOCK.lock().unwrap();
            let fixture = LockFixture::new();

            for name in ["", ".", "..", "../outside", "/tmp/outside", "nul\0name"] {
                assert!(DescriptorRelativeHostLock::prepare(&fixture.0, name).is_err());
                assert!(DescriptorRelativeHostLock::open(&fixture.0, ".locks", name).is_err());
            }
        }
    }
}
