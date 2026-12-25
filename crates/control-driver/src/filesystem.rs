//! Bounded filesystem leaves used by driver recovery.

use std::path::Path;

/// Recursively copies a recovery directory while rejecting symbolic links.
///
/// Directory ownership is applied to every created directory and regular file
/// when `ownership` is present. Other filesystem object kinds are rejected so
/// a recovery set cannot smuggle a device or link into the target tree.
///
/// # Errors
///
/// Returns the underlying filesystem error, including when `source` does not
/// exist, or an error when an unsupported filesystem object is encountered.
pub fn copy_directory(
    source: &Path,
    target: &Path,
    ownership: Option<(u32, u32)>,
) -> std::io::Result<()> {
    use std::os::unix::fs::chown;

    let entries = std::fs::read_dir(source)?;
    std::fs::create_dir_all(target)?;
    if let Some((uid, gid)) = ownership {
        chown(target, Some(uid), Some(gid))?;
    }
    for entry in entries {
        let entry = entry?;
        let file_type = entry.file_type()?;
        let destination = target.join(entry.file_name());
        if file_type.is_dir() {
            copy_directory(&entry.path(), &destination, ownership)?;
        } else if file_type.is_file() {
            std::fs::copy(entry.path(), &destination)?;
            if let Some((uid, gid)) = ownership {
                chown(&destination, Some(uid), Some(gid))?;
            }
        } else {
            return Err(std::io::Error::other(
                "recovery sets do not support symbolic links",
            ));
        }
    }
    Ok(())
}

/// Reports whether a directory tree holds at least one regular file.
///
/// # Errors
///
/// Returns the underlying filesystem error while reading the tree.
pub fn holds_files(path: &Path) -> std::io::Result<bool> {
    for entry in std::fs::read_dir(path)? {
        let entry = entry?;
        let file_type = entry.file_type()?;
        if file_type.is_file() || (file_type.is_dir() && holds_files(&entry.path())?) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Computes a saturating byte size for a regular-file directory tree.
///
/// # Errors
///
/// Returns the underlying filesystem error while reading the tree.
pub fn directory_size(path: &Path) -> std::io::Result<i64> {
    let mut size = 0_i64;
    for entry in std::fs::read_dir(path)? {
        let entry = entry?;
        let metadata = entry.metadata()?;
        if metadata.is_dir() {
            size = size.saturating_add(directory_size(&entry.path())?);
        } else if metadata.is_file() {
            size = size.saturating_add(i64::try_from(metadata.len()).unwrap_or(i64::MAX));
        }
    }
    Ok(size)
}

/// Writes a job secret using the driver's protected-file policy.
///
/// # Errors
///
/// Returns the underlying filesystem error while creating or updating the
/// secret file.
pub fn write_job_secret(directory: &Path, name: &str, value: &str) -> std::io::Result<()> {
    if name == "odoo.conf" {
        return crate::application::write_protected_configuration(&directory.join(name), value);
    }
    let path = directory.join(name);
    crate::application::write_secret(&path, value)?;
    if name == "pgpass" {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}
