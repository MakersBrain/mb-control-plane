//! Strong ETag and optimistic-concurrency request policy.

use axum::http::{HeaderMap, HeaderValue, header};

/// Failure to supply or parse the API's strong version precondition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConcurrencyError {
    /// The request omitted the `If-Match` header.
    Missing,
    /// The `If-Match` value does not match the required resource version form.
    Mismatch,
}

/// Extracts a positive version from an exact strong resource ETag.
pub fn expected_version(
    headers: &HeaderMap,
    resource_prefix: &str,
) -> Result<i64, ConcurrencyError> {
    let value = headers
        .get(header::IF_MATCH)
        .and_then(|value| value.to_str().ok())
        .ok_or(ConcurrencyError::Missing)?;
    let prefix = format!("\"{resource_prefix}-v");
    value
        .strip_prefix(&prefix)
        .and_then(|value| value.strip_suffix('"'))
        .and_then(|value| value.parse::<i64>().ok())
        .filter(|version| *version > 0)
        .ok_or(ConcurrencyError::Mismatch)
}

/// Creates the strong ETag emitted for a versioned API resource.
pub fn etag(resource_prefix: &str, version: i64) -> HeaderMap {
    let mut headers = HeaderMap::new();
    // The prefix is generated from trusted route/resource identifiers and the
    // version is numeric, so this value is guaranteed to be valid HTTP ASCII.
    let value = format!("\"{resource_prefix}-v{version}\"");
    headers.insert(
        header::ETAG,
        HeaderValue::from_maybe_shared(value).expect("ETag is ASCII"),
    );
    headers
}

#[cfg(test)]
mod tests {
    use axum::http::{HeaderMap, HeaderValue, header};

    use super::{ConcurrencyError, etag, expected_version};

    #[test]
    fn expected_version_requires_exact_strong_etag() {
        let mut headers = HeaderMap::new();
        assert_eq!(
            expected_version(&headers, "member-a-b"),
            Err(ConcurrencyError::Missing)
        );
        headers.insert(
            header::IF_MATCH,
            HeaderValue::from_static("W/\"member-a-b-v3\""),
        );
        assert_eq!(
            expected_version(&headers, "member-a-b"),
            Err(ConcurrencyError::Mismatch)
        );
        headers.insert(
            header::IF_MATCH,
            HeaderValue::from_static("\"member-a-b-v3\""),
        );
        assert_eq!(expected_version(&headers, "member-a-b"), Ok(3));
    }

    #[test]
    fn etag_emits_the_strong_version_contract() {
        assert_eq!(
            etag("member-a-b", 4).get(header::ETAG).unwrap(),
            "\"member-a-b-v4\""
        );
    }
}
