//! Compatibility facade for the shared runtime-secret capability.

pub use control_runtime_secrets::{
    SecretReferenceError, SecretReferenceResolver, SecretResolutionError, SecretString,
};

pub fn environment(name: &str) -> Result<Option<String>, String> {
    control_runtime_secrets::environment(name).map_err(|error| error.to_string())
}

#[cfg(not(test))]
pub fn required(name: &str) -> Result<String, String> {
    control_runtime_secrets::required(name).map_err(|error| error.to_string())
}

#[cfg(test)]
pub fn required(name: &str) -> Result<String, String> {
    if let Some(value) = test_support::mounted_secret(name)? {
        return Ok(value);
    }
    control_runtime_secrets::required(name).map_err(|error| error.to_string())
}

pub fn configuration(name: &str) -> Result<Option<String>, String> {
    control_runtime_secrets::configuration(name).map_err(|error| error.to_string())
}

pub fn required_configuration(name: &str) -> Result<String, String> {
    control_runtime_secrets::required_configuration(name).map_err(|error| error.to_string())
}

#[cfg(test)]
mod test_support {
    pub(super) fn mounted_secret(name: &str) -> Result<Option<String>, String> {
        let Some(root) = std::env::var_os("MAKERSBRAIN_TEST_SECRET_ROOT") else {
            return Ok(None);
        };
        let raw = match std::env::var(name) {
            Ok(value) => value,
            Err(std::env::VarError::NotPresent) => return Ok(None),
            Err(std::env::VarError::NotUnicode(_)) => {
                return Err(format!("{name} is not valid UTF-8"));
            }
        };
        let leaf = raw
            .strip_prefix("@/run/secrets/")
            .filter(|leaf| {
                !leaf.is_empty()
                    && !leaf.contains('/')
                    && leaf.bytes().all(|byte| {
                        byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.')
                    })
            })
            .ok_or_else(|| format!("{name} secret reference has an unsafe path"))?;
        let path = std::path::PathBuf::from(root).join(leaf);
        let metadata = std::fs::symlink_metadata(&path)
            .map_err(|_| format!("{name} secret reference is unavailable"))?;
        if !metadata.file_type().is_file() || metadata.len() > 64 * 1024 {
            return Err(format!(
                "{name} secret reference is not a bounded regular file"
            ));
        }
        let mut value = std::fs::read_to_string(path)
            .map_err(|_| format!("{name} secret reference is unreadable UTF-8"))?;
        if value.ends_with('\n') {
            value.pop();
            if value.ends_with('\r') {
                value.pop();
            }
        }
        if value.bytes().any(|byte| matches!(byte, 0 | b'\r' | b'\n')) {
            return Err(format!("{name} secret must contain exactly one text line"));
        }
        Ok(Some(value))
    }
}
