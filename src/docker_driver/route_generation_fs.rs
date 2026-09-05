//! Safe descriptor-relative adapters for immutable route generations.
//!
//! This module is deliberately neutral with respect to startup and release
//! publication protocols. Protocol modules own their identities and state;
//! `control-driver-os` owns the raw filesystem boundary, while this module owns
//! route-specific validation, bounds, digests, and selector semantics.
#![allow(dead_code)]

use std::ffi::{CString, OsStr};
use std::fs::File;
use std::io::{self, Read as _};
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Component, Path};

pub(super) use control_driver_os::descriptor::{
    create_at_file, mkdir_at, open_at_append_file, open_at_directory, open_at_file, open_directory,
    rename_exchange, symlink_at, unlink_at, validate_directory, validate_regular_file,
    validate_symlink_at,
};
use sha2::{Digest as _, Sha256};

pub(super) const GENERATIONS_DIRECTORY: &str = "generations";
pub(super) const CURRENT_SELECTOR: &str = "current";
pub(super) const MAX_ROUTE_BYTES: usize = 65_536;
const MAX_SELECTOR_BYTES: usize = 128;
pub(super) const ROUTE_ROOT_MODE: u32 = 0o750;
pub(super) const GENERATIONS_MODE: u32 = 0o750;
pub(super) const STAGING_MODE: u32 = 0o700;
pub(super) const SEALED_MODE: u32 = 0o750;
pub(super) const FILE_MODE: u32 = 0o640;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct PriorSelector {
    target: String,
    directory_dev: u64,
    directory_ino: u64,
}

impl PriorSelector {
    pub(super) fn from_recorded(
        target: String,
        directory_device: u64,
        directory_inode: u64,
    ) -> io::Result<Self> {
        validate_selector_target(&target)?;
        if directory_device == 0 || directory_inode == 0 {
            return Err(invalid_input(
                "recorded selector directory identity is invalid",
            ));
        }
        Ok(Self {
            target,
            directory_dev: directory_device,
            directory_ino: directory_inode,
        })
    }

    pub(super) fn target(&self) -> &str {
        &self.target
    }

    pub(super) fn directory_device(&self) -> u64 {
        self.directory_dev
    }

    pub(super) fn directory_inode(&self) -> u64 {
        self.directory_ino
    }
}

/// Read the live selector for durable admission evidence. The observation is
/// exact only when both reads agree and the target is a safe direct generation
/// directory on the route root filesystem.
pub(super) fn observe_current_selector(route_root: &Path) -> io::Result<PriorSelector> {
    let root = open_directory(route_root)?;
    validate_directory(&root, ROUTE_ROOT_MODE, "route root")?;
    let generations = open_at_directory(&root, &cstring(GENERATIONS_DIRECTORY)?)?;
    validate_directory(
        &generations,
        GENERATIONS_MODE,
        "route generations directory",
    )?;
    ensure_same_filesystem(&root, &generations)?;
    observe_selector_from_handles(&root, &generations)
}

/// Re-open a selector target persisted by the database and bind it to its
/// current directory identity.
pub(super) fn observe_generation_selector(
    route_root: &Path,
    target: &str,
) -> io::Result<PriorSelector> {
    let root = open_directory(route_root)?;
    validate_directory(&root, ROUTE_ROOT_MODE, "route root")?;
    let generations = open_at_directory(&root, &cstring(GENERATIONS_DIRECTORY)?)?;
    validate_directory(
        &generations,
        GENERATIONS_MODE,
        "route generations directory",
    )?;
    ensure_same_filesystem(&root, &generations)?;
    observe_selector_target(&generations, target.to_owned())
}

pub(super) fn validate_route_bytes(contents: &[u8]) -> io::Result<()> {
    if contents.is_empty()
        || contents.len() > MAX_ROUTE_BYTES
        || contents.contains(&0)
        || !contents.ends_with(b"\n")
    {
        return Err(invalid_input(
            "route configuration must be bounded, non-empty, NUL-free, and newline terminated",
        ));
    }
    Ok(())
}

pub(super) fn validate_digest(value: &str, description: &str) -> io::Result<()> {
    let valid = value.strip_prefix("sha256:").is_some_and(|hex| {
        hex.len() == 64
            && hex
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    });
    if valid {
        Ok(())
    } else {
        Err(invalid_input(format!("{description} is invalid")))
    }
}

pub(super) fn validate_selector_target(target: &str) -> io::Result<()> {
    let path = Path::new(target);
    let mut components = path.components();
    if components.next() != Some(Component::Normal(OsStr::new(GENERATIONS_DIRECTORY))) {
        return Err(invalid_state(
            "route selector escapes the generations directory",
        ));
    }
    let Some(Component::Normal(name)) = components.next() else {
        return Err(invalid_state("route selector has no generation name"));
    };
    if components.next().is_some()
        || name.is_empty()
        || name.as_bytes().len() > 64
        || !name
            .as_bytes()
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'-')
    {
        return Err(invalid_state(
            "route selector target is not a direct generation child",
        ));
    }
    Ok(())
}

pub(super) fn selector_generation_name(target: &str) -> io::Result<&str> {
    validate_selector_target(target)?;
    Path::new(target)
        .components()
        .nth(1)
        .and_then(|component| match component {
            Component::Normal(value) => value.to_str(),
            _ => None,
        })
        .ok_or_else(|| invalid_state("route selector generation name is invalid"))
}

pub(super) fn observe_selector_from_handles(
    root: &File,
    generations: &File,
) -> io::Result<PriorSelector> {
    let selector = cstring(CURRENT_SELECTOR)?;
    let first = read_link_at(root, &selector)?;
    let observed = observe_selector_target(generations, first.clone())?;
    let second = read_link_at(root, &selector)?;
    if second != first {
        return Err(invalid_state("route selector changed during observation"));
    }
    Ok(observed)
}

pub(super) fn observe_selector_target(
    generations: &File,
    target: String,
) -> io::Result<PriorSelector> {
    let generation_name = selector_generation_name(&target)?;
    let selected = open_at_directory(generations, &cstring(generation_name)?)?;
    validate_directory(&selected, SEALED_MODE, "selected route generation")?;
    ensure_same_filesystem(generations, &selected)?;
    let metadata = selected.metadata()?;
    Ok(PriorSelector {
        target,
        directory_dev: metadata.dev(),
        directory_ino: metadata.ino(),
    })
}

pub(super) fn validate_current_selector(root: &File, expected: &str) -> io::Result<()> {
    let name = cstring(CURRENT_SELECTOR)?;
    validate_symlink_at(root, &name)?;
    let observed = read_link_at(root, &name)?;
    validate_selector_target(&observed)?;
    if observed != expected {
        return Err(invalid_state(
            "selected route generation does not match candidate",
        ));
    }
    Ok(())
}

pub(super) fn digest_bytes(bytes: &[u8]) -> String {
    format!("sha256:{:x}", Sha256::digest(bytes))
}

pub(super) fn ensure_same_filesystem(parent: &File, child: &File) -> io::Result<()> {
    if parent.metadata()?.dev() != child.metadata()?.dev() {
        return Err(invalid_state(
            "route generation crosses a filesystem boundary",
        ));
    }
    Ok(())
}

pub(super) fn cstring(value: impl AsRef<str>) -> io::Result<CString> {
    CString::new(value.as_ref()).map_err(|_| invalid_input("filesystem name contains a NUL"))
}

pub(super) fn read_link_at(parent: &File, name: &CString) -> io::Result<String> {
    let bytes = control_driver_os::descriptor::read_link_at(parent, name, MAX_SELECTOR_BYTES)?;
    String::from_utf8(bytes).map_err(|_| invalid_state("route selector target is not UTF-8"))
}

pub(super) fn read_bounded(file: File, bound: usize) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    file.take(u64::try_from(bound + 1).map_err(io::Error::other)?)
        .read_to_end(&mut bytes)?;
    if bytes.len() > bound {
        return Err(invalid_state("generation file exceeds its bound"));
    }
    Ok(bytes)
}

pub(super) fn visit_generation_entries(
    directory: &File,
    visitor: impl FnMut(&str) -> io::Result<()>,
) -> io::Result<()> {
    control_driver_os::descriptor::visit_utf8_entries(
        directory,
        "startup generation contains a non-UTF-8 name",
        visitor,
    )
}

pub(super) fn invalid_input(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message.into())
}

pub(super) fn invalid_state(message: impl Into<String>) -> io::Error {
    io::Error::other(message.into())
}
