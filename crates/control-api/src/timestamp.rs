//! Fallible formatting for timestamps exposed by the HTTP API.

use thiserror::Error;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

/// A timestamp cannot be represented by the API's RFC 3339 wire format.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
#[error("timestamp is outside RFC 3339 range")]
pub struct TimestampError;

/// Formats one timestamp using the API's stable RFC 3339 representation.
pub fn format_api_timestamp(value: OffsetDateTime) -> Result<String, TimestampError> {
    value.format(&Rfc3339).map_err(|_| TimestampError)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn epoch_uses_the_browser_compatible_rfc3339_shape() {
        assert_eq!(
            format_api_timestamp(OffsetDateTime::UNIX_EPOCH).unwrap(),
            "1970-01-01T00:00:00Z"
        );
    }

    #[test]
    fn extreme_values_return_a_bounded_error() {
        let error = format_api_timestamp(time::Date::MIN.midnight().assume_utc()).unwrap_err();
        assert_eq!(error, TimestampError);
        assert_eq!(error.to_string(), "timestamp is outside RFC 3339 range");
    }
}
