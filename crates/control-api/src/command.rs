//! Idempotent command request policy and persistence-facing types.

pub use control_persistence::api_commands::*;

/// Bounded validation failures for an idempotency key supplied by a client.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum IdempotencyKeyError {
    /// The command did not include an idempotency key.
    #[error("Idempotency-Key is required")]
    Missing,
    /// The key contains bytes outside the stable command-key alphabet or is
    /// outside the one-to-255-byte bound.
    #[error("Idempotency-Key contains invalid characters")]
    Invalid,
}

/// Validates and returns a command's idempotency key.
///
/// The key is deliberately limited to the documented wire alphabet so the
/// persistence layer receives a stable, bounded identifier and cannot be
/// exposed to unbounded request input.
pub fn validate_idempotency_key(
    headers: &axum::http::HeaderMap,
) -> Result<&str, IdempotencyKeyError> {
    let value = headers
        .get("idempotency-key")
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .ok_or(IdempotencyKeyError::Missing)?;
    if (1..=255).contains(&value.len())
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b':' | b'/' | b'-')
        })
    {
        Ok(value)
    } else {
        Err(IdempotencyKeyError::Invalid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::{HeaderMap, HeaderValue};

    #[test]
    fn validation_preserves_bounded_command_key_policy() {
        let mut headers = HeaderMap::new();
        assert_eq!(
            validate_idempotency_key(&headers),
            Err(IdempotencyKeyError::Missing)
        );
        headers.insert("idempotency-key", HeaderValue::from_static("order/1_v2"));
        assert_eq!(validate_idempotency_key(&headers), Ok("order/1_v2"));
        headers.insert("idempotency-key", HeaderValue::from_static("bad key"));
        assert_eq!(
            validate_idempotency_key(&headers),
            Err(IdempotencyKeyError::Invalid)
        );
    }
}
