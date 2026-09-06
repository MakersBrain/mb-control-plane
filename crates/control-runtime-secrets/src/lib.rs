//! Bounded runtime-secret resolution for process composition.
#![deny(missing_docs)]
#![forbid(unsafe_code)]

use std::path::Path;

use thiserror::Error;

const SECRET_REFERENCE_PREFIX: &str = "@/run/secrets/";
const MAXIMUM_SECRET_BYTES: u64 = 64 * 1024;

/// A bounded failure while resolving secret or ordinary configuration input.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum SecretResolutionError {
    /// A required value was absent or empty.
    #[error("{name} is required")]
    Required {
        /// Configuration variable name; never its value.
        name: Box<str>,
    },
    /// An environment value was not valid UTF-8.
    #[error("{name} is not valid UTF-8")]
    NonUnicode {
        /// Configuration variable name; never its value.
        name: Box<str>,
    },
    /// Ordinary configuration attempted to use the secret-reference grammar.
    #[error("{name} is ordinary configuration and must not use a secret reference")]
    SecretUsedAsConfiguration {
        /// Configuration variable name; never its value.
        name: Box<str>,
    },
    /// Secret material was supplied directly instead of by mounted reference.
    #[error("{name} secret must use an explicit @/run/secrets/<leaf> reference")]
    DirectSecret {
        /// Configuration variable name; never its value.
        name: Box<str>,
    },
    /// A mounted reference was outside the approved root.
    #[error("{name} secret reference must be below /run/secrets")]
    OutsideMount {
        /// Configuration variable name; never its value.
        name: Box<str>,
    },
    /// A mounted reference had an unsafe leaf.
    #[error("{name} secret reference has an unsafe path")]
    UnsafePath {
        /// Configuration variable name; never its value.
        name: Box<str>,
    },
    /// A referenced secret could not be inspected.
    #[error("{name} secret reference is unavailable")]
    Unavailable {
        /// Configuration variable name; never its value.
        name: Box<str>,
    },
    /// A referenced secret was not a bounded regular file.
    #[error("{name} secret reference is not a bounded regular file")]
    NotBoundedFile {
        /// Configuration variable name; never its value.
        name: Box<str>,
    },
    /// A referenced secret was not readable UTF-8.
    #[error("{name} secret reference is unreadable UTF-8")]
    UnreadableUtf8 {
        /// Configuration variable name; never its value.
        name: Box<str>,
    },
    /// Secret files must contain exactly one logical line.
    #[error("{name} secret must contain exactly one text line")]
    NotSingleLine {
        /// Configuration variable name; never its value.
        name: Box<str>,
    },
}

fn named(name: &str) -> Box<str> {
    name.to_owned().into_boxed_str()
}

/// Owned secret material that is redacted from diagnostics.
#[derive(PartialEq, Eq)]
pub struct SecretString(Box<str>);

impl SecretString {
    /// Wraps already resolved secret material.
    pub fn new(value: String) -> Self {
        Self(value.into_boxed_str())
    }

    /// Exposes secret material only while constructing its narrow runtime capability.
    pub fn expose_for_construction(self) -> String {
        self.0.into_string()
    }
}

impl From<String> for SecretString {
    fn from(value: String) -> Self {
        Self::new(value)
    }
}

impl From<&str> for SecretString {
    fn from(value: &str) -> Self {
        Self::new(value.to_owned())
    }
}

impl std::fmt::Debug for SecretString {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("SecretString([REDACTED])")
    }
}

/// Bounded classification for resolving a durable service-secret reference.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum SecretReferenceError {
    /// The logical reference violates the reference grammar.
    #[error("secret reference is invalid")]
    InvalidReference,
    /// The configured root or referenced value is unavailable.
    #[error("secret reference is unavailable")]
    Unavailable,
}

/// Resolves validated service-secret references at an external-effect boundary.
///
/// The resolver owns no secret material. It validates the logical reference,
/// constrains configured filesystem roots after canonicalization, and returns
/// the value only to the caller constructing an authenticated integration.
#[derive(Clone, Copy, Debug, Default)]
pub struct SecretReferenceResolver;

impl SecretReferenceResolver {
    /// Resolves one validated logical service-secret reference.
    ///
    /// # Errors
    ///
    /// Returns [`SecretReferenceError::InvalidReference`] when the logical
    /// reference is invalid and [`SecretReferenceError::Unavailable`] when its
    /// configured root or value cannot be read.
    pub fn resolve(&self, reference: &str) -> Result<String, SecretReferenceError> {
        validate_service_reference(reference)?;
        let root_variable = if reference.ends_with("/paperless") {
            "CONTROL_PAPERLESS_SECRET_ROOT"
        } else {
            "CONTROL_SECRET_ROOT"
        };
        let configured_root =
            configuration(root_variable).map_err(|_| SecretReferenceError::Unavailable)?;
        if let Some(root) = configured_root {
            if root.trim().is_empty() {
                return Err(SecretReferenceError::Unavailable);
            }
            let root =
                std::fs::canonicalize(root).map_err(|_| SecretReferenceError::Unavailable)?;
            let resolved = std::fs::canonicalize(root.join(reference))
                .map_err(|_| SecretReferenceError::Unavailable)?;
            if !resolved.starts_with(&root) {
                return Err(SecretReferenceError::InvalidReference);
            }
            let value = std::fs::read_to_string(resolved)
                .map_err(|_| SecretReferenceError::Unavailable)?
                .trim_end_matches(['\r', '\n'])
                .to_owned();
            if value.is_empty() {
                return Err(SecretReferenceError::Unavailable);
            }
            return Ok(value);
        }

        let name = format!(
            "CONTROL_SECRET__{}",
            reference
                .chars()
                .map(|character| if character.is_ascii_alphanumeric() {
                    character.to_ascii_uppercase()
                } else {
                    '_'
                })
                .collect::<String>()
        );
        environment(&name)
            .map_err(|_| SecretReferenceError::Unavailable)?
            .filter(|value| !value.trim().is_empty())
            .ok_or(SecretReferenceError::Unavailable)
    }
}

fn validate_service_reference(reference: &str) -> Result<(), SecretReferenceError> {
    if reference.is_empty()
        || reference.len() > 180
        || !reference.split('/').all(|segment| {
            !segment.is_empty()
                && segment.len() <= 64
                && segment
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        })
    {
        return Err(SecretReferenceError::InvalidReference);
    }
    Ok(())
}

/// Reads an optional mounted secret reference from process environment.
///
/// # Errors
///
/// Returns a typed validation or filesystem failure. Direct secret values are
/// rejected.
pub fn environment(name: &str) -> Result<Option<String>, SecretResolutionError> {
    let raw = match std::env::var(name) {
        Ok(value) => value,
        Err(std::env::VarError::NotPresent) => return Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => {
            return Err(SecretResolutionError::NonUnicode { name: named(name) });
        }
    };
    resolve(name, raw)
}

/// Reads a required mounted secret reference.
///
/// # Errors
///
/// Returns [`SecretResolutionError::Required`] when absent or empty and
/// propagates typed resolution failures from [`environment`].
pub fn required(name: &str) -> Result<String, SecretResolutionError> {
    environment(name)?
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| SecretResolutionError::Required { name: named(name) })
}

/// Reads optional ordinary, non-secret process configuration.
///
/// # Errors
///
/// Rejects non-UTF-8 values and values using secret-reference syntax.
pub fn configuration(name: &str) -> Result<Option<String>, SecretResolutionError> {
    match std::env::var(name) {
        Ok(value) => configuration_value(name, value).map(Some),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => {
            Err(SecretResolutionError::NonUnicode { name: named(name) })
        }
    }
}

fn configuration_value(name: &str, value: String) -> Result<String, SecretResolutionError> {
    if value.starts_with('@') {
        Err(SecretResolutionError::SecretUsedAsConfiguration { name: named(name) })
    } else {
        Ok(value)
    }
}

/// Reads required ordinary, non-secret process configuration.
///
/// # Errors
///
/// Returns [`SecretResolutionError::Required`] when absent or empty and
/// propagates validation failures from [`configuration`].
pub fn required_configuration(name: &str) -> Result<String, SecretResolutionError> {
    configuration(name)?
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| SecretResolutionError::Required { name: named(name) })
}

fn resolve(name: &str, raw: String) -> Result<Option<String>, SecretResolutionError> {
    let Some(path) = raw.strip_prefix('@') else {
        return Err(SecretResolutionError::DirectSecret { name: named(name) });
    };
    let leaf = validate_secret_path(name, Path::new(path))?;
    read_secret(name, &mounted_secret_root().join(leaf)).map(Some)
}

fn mounted_secret_root() -> std::path::PathBuf {
    #[cfg(any(test, feature = "test-secret-root"))]
    if let Some(root) = std::env::var_os("MAKERSBRAIN_TEST_SECRET_ROOT") {
        return root.into();
    }
    Path::new("/run/secrets").to_owned()
}

fn read_secret(name: &str, path: &Path) -> Result<String, SecretResolutionError> {
    let metadata = std::fs::symlink_metadata(path)
        .map_err(|_| SecretResolutionError::Unavailable { name: named(name) })?;
    if !metadata.file_type().is_file() || metadata.len() > MAXIMUM_SECRET_BYTES {
        return Err(SecretResolutionError::NotBoundedFile { name: named(name) });
    }
    let mut value = std::fs::read_to_string(path)
        .map_err(|_| SecretResolutionError::UnreadableUtf8 { name: named(name) })?;
    if value.ends_with('\n') {
        value.pop();
        if value.ends_with('\r') {
            value.pop();
        }
    }
    if value.bytes().any(|byte| matches!(byte, 0 | b'\r' | b'\n')) {
        return Err(SecretResolutionError::NotSingleLine { name: named(name) });
    }
    Ok(value)
}

fn validate_secret_path(name: &str, path: &Path) -> Result<String, SecretResolutionError> {
    let rendered = path.to_string_lossy();
    let leaf = rendered
        .strip_prefix(SECRET_REFERENCE_PREFIX.trim_start_matches('@'))
        .ok_or_else(|| SecretResolutionError::OutsideMount { name: named(name) })?;
    if leaf.is_empty()
        || leaf.contains('/')
        || !leaf
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
    {
        return Err(SecretResolutionError::UnsafePath { name: named(name) });
    }
    Ok(leaf.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_string_debug_is_redacted() {
        let secret = SecretString::new("sentinel-secret-value".into());
        let rendered = format!("{secret:?}");
        assert_eq!(rendered, "SecretString([REDACTED])");
    }

    #[test]
    fn direct_secret_values_are_rejected() {
        assert!(resolve("FIXTURE", "direct-value".into()).is_err());
    }

    #[test]
    fn service_references_reject_empty_traversal_and_oversized_segments() {
        let resolver = SecretReferenceResolver;
        for reference in ["", "docker//odoo", "docker/../odoo"] {
            assert_eq!(
                resolver.resolve(reference),
                Err(SecretReferenceError::InvalidReference)
            );
        }
        let oversized = format!("docker/{}/odoo", "a".repeat(65));
        assert_eq!(
            resolver.resolve(&oversized),
            Err(SecretReferenceError::InvalidReference)
        );
    }

    #[test]
    fn secret_references_are_not_ordinary_configuration() {
        let error = configuration_value("FIXTURE", "@/run/secrets/fixture".into()).unwrap_err();
        assert!(matches!(
            error,
            SecretResolutionError::SecretUsedAsConfiguration { .. }
        ));
        assert_eq!(
            configuration_value("FIXTURE", "ordinary-value".into()).unwrap(),
            "ordinary-value"
        );
    }

    #[test]
    fn references_cannot_escape_the_secret_mount() {
        for value in ["@/tmp/value", "@/run/secrets/../value", "@relative"] {
            assert!(resolve("FIXTURE", value.into()).is_err(), "{value}");
        }
    }

    #[test]
    fn a_bounded_single_line_secret_is_read_without_its_newline() {
        let directory =
            std::env::temp_dir().join(format!("mb-runtime-secret-{}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        let path = directory.join("fixture");
        std::fs::write(&path, "recognizable-secret\n").unwrap();
        assert_eq!(
            read_secret("FIXTURE", &path).unwrap(),
            "recognizable-secret"
        );
        std::fs::write(&path, "first\nsecond\n").unwrap();
        assert!(read_secret("FIXTURE", &path).is_err());
        std::fs::remove_file(path).unwrap();
        std::fs::remove_dir(directory).unwrap();
    }
}
